/* 2021-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

#include "server.h"
#include "transport.h"
#include "connections.h"
#include "kex.h"
#include "logger.h"
#include "acp.h"
#include "async.h"
#include "csp.h"
#include "encoding.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "stringutils.h"
#include "timestamp.h"

#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
#include "ratchet_sync.h"
#endif

/** \cond */
/*! \brief Per-worker server receive context. */
typedef struct server_receiver_state
{
	qsms_connection_state* pcns; /*!< Reserved pool slot owned by worker. */
	const qsms_server_signature_key* pprik; /*!< Borrowed signing identity, valid until worker exit. */
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t); /*!< Borrowed callback; message valid only during invocation. */
	void (*disconnect_callback)(qsms_connection_state*); /*!< Borrowed callback before slot release. */
} server_receiver_state;
/** \endcond */

/** \cond */
volatile bool m_server_pause;
volatile bool m_server_run;
/*! Singleton server ownership gate. */
static volatile int32_t m_server_owner = 0;

#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
/*! \brief Singleton server's borrowed synchronized owner callback, valid until workers join. */
static qsms_sync_owner_callback m_server_sync_callback = NULL;
/*! \brief Application context borrowed by all synchronized worker callbacks. */
static void* m_server_sync_context = NULL;
/*! \brief Server-wide automatic symmetric ratchet interval in milliseconds. */
static uint64_t m_server_sync_interval = 0U;
#endif


/*! Server accept polling interval in microseconds. */
#define QSMS_SERVER_ACCEPT_INTERVAL 100000L

/*! Shutdown pool drain polling interval in milliseconds. */
#define QSMS_SERVER_SHUTDOWN_INTERVAL 10U

/*! \brief Initialize responder handshake state from the reserved server slot.
* \param kss: Writable responder handshake state.
* \param prcv: Borrowed receiver context with signing identity and reserved slot.
*/
static void server_state_initialize(qsms_kex_simplex_server_state* kss, const server_receiver_state* prcv)
{
	qsc_memutils_copy(kss->keyid, prcv->pprik->keyid, QSMS_KEYID_SIZE);
	qsc_memutils_copy(kss->sigkey, prcv->pprik->sigkey, QSMS_ASYMMETRIC_SIGNING_KEY_SIZE);
	qsc_memutils_copy(kss->verkey, prcv->pprik->verkey, QSMS_ASYMMETRIC_VERIFY_KEY_SIZE);
	qsc_memutils_clear(&prcv->pcns->rtcs, QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE);
	kss->expiration = prcv->pprik->expiration;
	prcv->pcns->receiver = true;
}

/*! \brief Run the server handshake and receive loop for one reserved slot.
* \param prcv: Worker-owned receiver context; released when the worker exits.
*/
static void server_receive_loop(void* prcv)
{
	QSMS_ASSERT(prcv != NULL);

	qsms_network_packet pkt = { 0 };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0 };
	qsms_kex_simplex_server_state* pkss;
	server_receiver_state* pprcv;
	uint8_t* rbuf;
	size_t mlen;
	size_t plen;
	size_t capacity;
	uint64_t frame_start;
	size_t slen;
	qsms_errors qerr;
	uint32_t cid;

	pprcv = (server_receiver_state*)prcv;
	cid = pprcv->pcns->cid;
	qsc_memutils_copy(cadd, (const char*)pprcv->pcns->target.address, sizeof(cadd));
	#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
	/* Keep the pool's actual connection state and unique CID until the owner exits.
	 * Rebuilding a separate connection would discard the reservation identity. */
	pkss = (qsms_kex_simplex_server_state*)qsc_memutils_calloc(1U, sizeof(qsms_kex_simplex_server_state));
	qerr = qsms_error_memory_allocation;

	if (pkss != NULL)
	{
		server_state_initialize(pkss, pprcv);
		qerr = qsms_kex_simplex_server_key_exchange(pkss, pprcv->pcns);
		qsc_memutils_secure_erase(pkss, sizeof(*pkss));
		qsc_memutils_alloc_free(pkss);
		pkss = NULL;

		if (qerr == qsms_error_none)
		{
			qerr = qsms_sync_run(pprcv->pcns, m_server_sync_callback, m_server_sync_context,
				m_server_sync_interval, qsms_sync_kind_symmetric);
		}
	}

	if (qerr != qsms_error_none)
	{
		qsms_log_message(qsms_messages_kex_fail);
	}

	qsms_connections_close_reset(cid);
	qsc_memutils_secure_erase(pprcv, sizeof(server_receiver_state));
	qsc_memutils_alloc_free(pprcv);
	return;
#endif

	pkss = (qsms_kex_simplex_server_state*)qsc_memutils_malloc(sizeof(qsms_kex_simplex_server_state));

	if (pkss != NULL)
	{
		server_state_initialize(pkss, pprcv);
		qerr = qsms_kex_simplex_server_key_exchange(pkss, pprcv->pcns);
		qsc_memutils_secure_erase(pkss, sizeof(qsms_kex_simplex_server_state));
		qsc_memutils_alloc_free(pkss);
		pkss = NULL;

		if (qerr == qsms_error_none)
		{
			capacity = QSMS_HEADER_SIZE;
			rbuf = (uint8_t*)qsc_memutils_malloc(capacity);

			if (rbuf != NULL)
			{
				plen = 0U;

				while (pprcv->pcns->target.connection_status == qsc_socket_state_connected)
				{
					mlen = 0U;
					slen = 0U;

					qsc_socket_set_last_error(qsc_socket_exception_success);
					plen = qsms_transport_header(&pprcv->pcns->target, rbuf, &frame_start);

					if (plen == QSMS_HEADER_SIZE)
					{
						qsms_packet_header_deserialize(rbuf, &pkt);

						if (pkt.msglen > 0U && pkt.msglen <= QSMS_MESSAGE_MAX)
						{
							uint8_t* rtmp;

							plen = pkt.msglen + QSMS_HEADER_SIZE;
							rtmp = (uint8_t*)qsc_memutils_realloc(rbuf, plen);

							if (rtmp != NULL)
							{
								rbuf = rtmp;
								capacity = plen;
								mlen = (qsms_transport_receive(&pprcv->pcns->target, rbuf + QSMS_HEADER_SIZE, plen - QSMS_HEADER_SIZE, frame_start) == true) ? plen : 0U;

								if (mlen == plen)
								{
									pkt.pmessage = rbuf + QSMS_HEADER_SIZE;

									if (pkt.flag == qsms_flag_encrypted_message)
									{
										uint8_t* mstr;

										if (pkt.msglen <= QSMS_SIMPLEX_MACTAG_SIZE)
										{
											qsms_log_write(qsms_messages_receive_fail, cadd);
											break;
										}

										slen = pkt.msglen - QSMS_SIMPLEX_MACTAG_SIZE + 1U;
										mstr = (uint8_t*)qsc_memutils_malloc(slen);

										if (mstr != NULL)
										{
											qsc_memutils_clear(mstr, slen);

											qerr = qsms_packet_decrypt(pprcv->pcns, mstr, &mlen, &pkt);

											if (qerr == qsms_error_none)
											{
												if (mlen < slen)
												{
													mstr[mlen] = 0U;
												}

												pprcv->receive_callback(pprcv->pcns, mstr, mlen);
											}
											else
											{
												/* close the connection on authentication failure */
												qsms_log_write(qsms_messages_decryption_fail, cadd);
												qsc_memutils_secure_erase(mstr, slen);
												qsc_memutils_alloc_free(mstr);
												break;
											}

											qsc_memutils_secure_erase(mstr, slen);
											qsc_memutils_alloc_free(mstr);
										}
										else
										{
											/* close the connection on memory allocation failure */
											qsms_log_write(qsms_messages_allocate_fail, cadd);
											break;
										}
									}
									else if (pkt.flag == qsms_flag_error_condition)
									{
										if (qsms_decrypt_error_message(&qerr, pprcv->pcns, rbuf) == true)
										{
											qsms_log_system_error(qerr);
										}

										break;
									}
									else
									{
										/* Reject an unknown packet flag and terminate the session. */
										qsms_log_write(qsms_messages_receive_fail, cadd);
										break;
									}
								}
								else
								{
									qsms_log_write(qsms_messages_receive_fail, cadd);
									break;
								}
							}
							else
							{
								/* close the connection on memory allocation failure */
								qsms_log_write(qsms_messages_allocate_fail, cadd);
								break;
							}
						}
						else
						{
							/* close the connection on memory reallocation failure */
							qsms_log_write(qsms_messages_allocate_fail, cadd);
							break;
						}
					}
					else
					{
						break;
					}
				}

				qsc_memutils_secure_erase(rbuf, capacity);

				qsc_memutils_alloc_free(rbuf);
			}
			else
			{
				/* close the connection on memory allocation failure */
				qsms_log_write(qsms_messages_allocate_fail, cadd);
			}

			if (pprcv->disconnect_callback != NULL)
			{
				pprcv->disconnect_callback(pprcv->pcns);
			}
		}
		else
		{
			qsms_log_message(qsms_messages_kex_fail);
		}
	}
	else
	{
		qsms_log_message(qsms_messages_allocate_fail);
	}

	qsms_connections_close_reset(cid);
	qsc_memutils_secure_erase(pprcv, sizeof(server_receiver_state));
	qsc_memutils_alloc_free(pprcv);
}

/*! \brief Run the singleton server accept loop and drain workers on shutdown.
* \param kset: Borrowed signing identity, valid until return.
* \param source: Caller-owned listener socket; closed by server before return.
* \param receive_callback: Borrowed receive callback; data valid only during invocation.
* \param disconnect_callback: Borrowed disconnect callback before releasing the slot.
* \return Protocol status; nonzero on startup or listener failure.
*/
static qsms_errors server_start(const qsms_server_signature_key* kset,
	qsc_socket* source,
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(qsms_connection_state*))
{
	QSMS_ASSERT(kset != NULL);
	QSMS_ASSERT(source != NULL);
	#if !defined(QSMS_RATCHET_SYNC_INTEGRATION)
	QSMS_ASSERT(receive_callback != NULL);
#endif

	qsc_thread workers[QSMS_CONNECTIONS_MAX] = { 0 };
	qsc_socket_exceptions res;
	qsms_errors qerr;

	qerr = qsms_error_none;

	if (qsms_connections_initialize(QSMS_CONNECTIONS_MAX) == true)
	{
		while (qsc_async_atomic_bool_load(&m_server_run) == true)
		{
			qsc_socket target;
			struct timeval timeout = { 0, QSMS_SERVER_ACCEPT_INTERVAL };

			if (qsc_async_atomic_bool_load(&m_server_pause) == true || qsc_socket_receive_ready(source, &timeout) == false)
			{
				if (qsc_async_atomic_bool_load(&m_server_pause) == true)
				{
					qsc_async_thread_sleep(QSMS_SERVER_PAUSE_INTERVAL);
				}

				continue;
			}

			if (qsc_async_atomic_bool_load(&m_server_run) == false)
			{
				break;
			}

			qsc_memutils_clear(&target, sizeof(target));
			res = qsc_socket_accept(source, &target);

			if (res == qsc_socket_exception_success)
			{
				qsms_connection_state* cns;

				cns = qsms_connections_next();

				if (cns != NULL)
				{
					server_receiver_state* prcv;
					uint32_t cid;

					cid = cns->cid;

					if (workers[cid] != 0)
					{
						qsc_async_thread_wait(workers[cid]);
						workers[cid] = 0;
					}

					cns->target = target;
					cns->target.instance = qsc_csp_uint32();
					cns->target.connection_status = qsc_socket_state_connected;
					prcv = (server_receiver_state*)qsc_memutils_malloc(sizeof(server_receiver_state));

					if (prcv != NULL)
					{
						qsc_thread trcv;

						prcv->pcns = cns;
						prcv->pprik = kset;
						prcv->disconnect_callback = disconnect_callback;
						prcv->receive_callback = receive_callback;
						trcv = qsc_async_thread_create(&server_receive_loop, prcv);
						workers[cid] = trcv;

						if (trcv != 0)
						{
							qsms_log_write(qsms_messages_connect_success, (const char*)target.address);
						}
						else
						{
							qsms_connections_close_reset(cns->cid);
							qsc_memutils_alloc_free(prcv);
							qerr = qsms_error_memory_allocation;
							qsms_log_message(qsms_messages_allocate_fail);
						}
					}
					else
					{
						qsms_connections_close_reset(cns->cid);
						qerr = qsms_error_memory_allocation;
						qsms_log_message(qsms_messages_sockalloc_fail);
					}
				}
				else
				{
					(void)qsc_socket_close_socket(&target);
					qerr = qsms_error_hosts_exceeded;
					qsms_log_message(qsms_messages_queue_empty);
				}
			}
			else if (qsc_async_atomic_bool_load(&m_server_run) == true)
			{
				qerr = qsms_error_accept_fail;
				qsms_log_message(qsms_messages_accept_fail);
				break;
			}

			while (qsc_async_atomic_bool_load(&m_server_pause) == true &&
				qsc_async_atomic_bool_load(&m_server_run) == true)
			{
				qsc_async_thread_sleep(QSMS_SERVER_PAUSE_INTERVAL);
			}
		}

		qsms_connections_shutdown_active();

		/* The pool must outlive every active receiver thread. */
		while (qsms_connections_available() != qsms_connections_size())
		{
			qsc_async_thread_sleep(QSMS_SERVER_SHUTDOWN_INTERVAL);
		}

		for (size_t i = 0U; i < QSMS_CONNECTIONS_MAX; ++i)
		{
			qsc_async_thread_wait(workers[i]);
		}

		qsms_connections_dispose();
	}
	else
	{
		qerr = qsms_error_memory_allocation;
		qsms_log_message(qsms_messages_allocate_fail);
	}

	return qerr;
}
/** \endcond */

/* Public Functions */

/**
 * \brief Pause the server.
 *
 * \details
 * This function temporarily suspends the acceptance of new client connections. While paused, the server continues
 * to service existing connections but does not allow any new joins until it is resumed.
 */
void qsms_server_pause(void)
{
	qsc_async_atomic_bool_store(&m_server_pause, true);
}

/**
 * \brief Quit the server.
 *
 * \details
 * This function requests shutdown. The server-start caller stops accepting, signals active sockets, joins
 * receiver workers and closes its listener before returning. Callbacks must return cooperatively.
 */
void qsms_server_quit(void)
{
	qsc_async_atomic_bool_store(&m_server_run, false);
}

/**
 * \brief Resume the server listener.
 *
 * \details
 * This function resumes the server's listener functionality after it has been paused. Once resumed, the server will
 * once again accept new incoming client connections.
 */
void qsms_server_resume(void)
{
	qsc_async_atomic_bool_store(&m_server_pause, false);
}

/**
 * \brief Start the IPv4 multi-threaded server.
 *
 * \details
 * This function initializes and starts the QSMS server for IPv4 connections using a multi-threaded architecture.
 * It listens on the provided socket and uses the specified QSMS private key for secure key exchange and authentication.
 * Two callback functions are provided:
 * - A receive callback to process incoming client data streams.
 * - A disconnect callback to handle cleanup and resource deallocation when a client disconnects.
 *
 * \param source A pointer to the listener socket used by the server.
 * \param kset [const] A pointer to the QSMS server private signature key used for key exchange.
 * \param receive_callback A pointer to the function that processes incoming client data.
 * \param disconnect_callback A pointer to the function that handles client disconnect events.
 *
 * \return Returns a QSMS error code indicating the success or failure of starting the IPv4 server.
 */
qsms_errors qsms_server_start_ipv4(qsc_socket* source, 
	const qsms_server_signature_key* kset,
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(qsms_connection_state*))
{
#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
	/* The legacy callback-based server cannot coexist with exclusive synchronized owners. */
	return qsms_error_invalid_request;
#endif
	QSMS_ASSERT(kset != NULL);
	QSMS_ASSERT(receive_callback != NULL);

	qsc_ipinfo_ipv4_address addt = { 0 };
	qsc_socket_exceptions res;
	qsms_errors qerr;

	if (source == NULL || kset == NULL || receive_callback == NULL)
	{
		return qsms_error_invalid_input;
	}

	if (qsc_async_atomic_int32_compare_exchange(&m_server_owner, 0, 1) == false)
	{
		return qsms_error_invalid_request;
	}

	qsc_async_atomic_bool_store(&m_server_pause, false);
	qsc_async_atomic_bool_store(&m_server_run, true);
	qsms_logger_initialize(NULL);

	addt = qsc_ipinfo_ipv4_address_any();
	qsc_socket_server_initialize(source);
	res = qsc_socket_create(source, qsc_socket_address_family_ipv4, qsc_socket_transport_stream, qsc_socket_protocol_tcp);

	if (res == qsc_socket_exception_success)
	{
		res = qsc_socket_bind_ipv4(source, &addt, QSMS_SERVER_PORT);

		if (res == qsc_socket_exception_success)
		{
			res = qsc_socket_listen(source, QSC_SOCKET_SERVER_LISTEN_BACKLOG);

			if (res == qsc_socket_exception_success)
			{
				qerr = server_start(kset, source, receive_callback, disconnect_callback);
			}
			else
			{
				qerr = qsms_error_listener_fail;
				qsms_log_message(qsms_messages_listener_fail);
			}
		}
		else
		{
			qerr = qsms_error_connection_failure;
			qsms_log_message(qsms_messages_bind_fail);
		}
	}
	else
	{
		qerr = qsms_error_connection_failure;
		qsms_log_message(qsms_messages_create_fail);
	}

	(void)qsc_socket_close_socket(source);
	qsc_async_atomic_bool_store(&m_server_run, false);
	qsc_async_atomic_int32_store(&m_server_owner, 0);

	return qerr;
}

/**
 * \brief Start the IPv6 multi-threaded server.
 *
 * \details
 * This function initializes and starts the QSMS server for IPv6 connections using a multi-threaded design.
 * It listens on the provided IPv6 socket and employs the specified QSMS private key for secure communications.
 * The server uses two callback functions to process incoming client data and handle disconnect events.
 *
 * \param source A pointer to the listener socket used by the server.
 * \param kset [const] A pointer to the QSMS server private signature key used for key exchange and authentication.
 * \param receive_callback A pointer to the function that processes incoming client data.
 * \param disconnect_callback A pointer to the function that handles client disconnect events.
 *
 * \return Returns a QSMS error code indicating the outcome of starting the IPv6 server.
 */
qsms_errors qsms_server_start_ipv6(qsc_socket* source,
	const qsms_server_signature_key* kset,
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(qsms_connection_state*))
{
#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
	/* The legacy callback-based server cannot coexist with exclusive synchronized owners. */
	return qsms_error_invalid_request;
#endif
	QSMS_ASSERT(kset != NULL);
	QSMS_ASSERT(receive_callback != NULL);

	qsc_ipinfo_ipv6_address addt = { 0 };
	qsc_socket_exceptions res;
	qsms_errors qerr;

	if (source == NULL || kset == NULL || receive_callback == NULL)
	{
		return qsms_error_invalid_input;
	}

	if (qsc_async_atomic_int32_compare_exchange(&m_server_owner, 0, 1) == false)
	{
		return qsms_error_invalid_request;
	}

	qsc_async_atomic_bool_store(&m_server_pause, false);
	qsc_async_atomic_bool_store(&m_server_run, true);
	qsms_logger_initialize(NULL);

	addt = qsc_ipinfo_ipv6_address_any();
	qsc_socket_server_initialize(source);
	res = qsc_socket_create(source, qsc_socket_address_family_ipv6, qsc_socket_transport_stream, qsc_socket_protocol_tcp);

	if (res == qsc_socket_exception_success)
	{
		res = qsc_socket_bind_ipv6(source, &addt, QSMS_SERVER_PORT);

		if (res == qsc_socket_exception_success)
		{
			res = qsc_socket_listen(source, QSC_SOCKET_SERVER_LISTEN_BACKLOG);

			if (res == qsc_socket_exception_success)
			{
				qerr = server_start(kset, source, receive_callback, disconnect_callback);
			}
			else
			{
				qerr = qsms_error_listener_fail;
				qsms_log_message(qsms_messages_listener_fail);
			}
		}
		else
		{
			qerr = qsms_error_connection_failure;
			qsms_log_message(qsms_messages_bind_fail);
		}
	}
	else
	{
		qerr = qsms_error_connection_failure;
		qsms_log_message(qsms_messages_create_fail);
	}

	(void)qsc_socket_close_socket(source);
	qsc_async_atomic_bool_store(&m_server_run, false);
	qsc_async_atomic_int32_store(&m_server_owner, 0);

	return qerr;
}

#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
/*! \brief Run the synchronized multi-client Simplex server on an existing listener.
* \param source: Borrowed bound/listening TCP socket; caller retains descriptor ownership.
* \param identity: Borrowed signing credential, valid through worker joins and matching the revision.
* \param callback: Exclusive per-session callback, shared across independently owned workers.
* \param context: Caller-owned shared application context; caller synchronizes cross-worker access.
* \param interval: Automatic per-session symmetric rekey interval, zero disables scheduling.
* \return Native status. All worker sessions are joined before return; source remains caller-owned.
* \warning This singleton accepts only one server owner. Stop with qsms_server_quit; do not access
* the accepted sockets directly and do not retain borrowed owner state outside callbacks.
*/
qsms_errors qsms_sync_server_run(qsc_socket* source, const qsms_server_signature_key* identity,
	qsms_sync_owner_callback callback, void* context, uint64_t interval)
{
	qsms_errors error;
	uint64_t now;

	if (source == NULL || identity == NULL || callback == NULL)
	{
		return qsms_error_invalid_input;
	}

	if (qsc_intutils_verify(identity->config, (const uint8_t*)QSMS_CONFIG_STRING, QSMS_CONFIG_SIZE) != 0)
	{
		return qsms_error_unknown_protocol;
	}

	now = qsc_timestamp_datetime_utc();

	if (now == 0U || identity->expiration == 0U || identity->expiration < now)
	{
		return qsms_error_key_expired;
	}

	if (qsc_async_atomic_int32_compare_exchange(&m_server_owner, 0, 1) == false)
	{
		return qsms_error_invalid_request;
	}

	m_server_sync_callback = callback;
	m_server_sync_context = context;
	m_server_sync_interval = interval;
	qsc_async_atomic_bool_store(&m_server_pause, false);
	qsc_async_atomic_bool_store(&m_server_run, true);
	error = server_start(identity, source, NULL, NULL);
	qsc_async_atomic_bool_store(&m_server_run, false);
	m_server_sync_callback = NULL;
	m_server_sync_context = NULL;
	m_server_sync_interval = 0U;
	qsc_async_atomic_int32_store(&m_server_owner, 0);
	return error;
}
#endif
