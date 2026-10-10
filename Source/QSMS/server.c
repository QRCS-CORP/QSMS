#include "server.h"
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

/** \cond */
typedef struct server_receiver_state
{
	qsms_connection_state* pcns;
	const qsms_server_signature_key* pprik;
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t);
	void (*disconnect_callback)(qsms_connection_state*);
} server_receiver_state;
/** \endcond */

/** \cond */
volatile bool m_server_pause;
volatile bool m_server_run;
static socket_t m_server_listener_handle = QSC_UNINITIALIZED_SOCKET;
static bool m_server_listener_released = false;
static volatile int32_t m_server_listener_lock = 0;

/** Shutdown pool drain polling interval in milliseconds. */
#define QSMS_SERVER_SHUTDOWN_INTERVAL 10U

/** \brief Acquires the listener-handle spin lock for shutdown coordination. */
static void server_listener_lock(void)
{
	while (qsc_async_atomic_int32_compare_exchange(&m_server_listener_lock, 0, 1) == false)
	{
		qsc_async_thread_sleep(1U);
	}
}

/** \brief Releases the listener-handle spin lock. */
static void server_listener_unlock(void)
{
	qsc_async_atomic_int32_store(&m_server_listener_lock, 0);
}

/** \brief Publishes the active listening socket handle.
 * \param source: [const qsc_socket*] Live listening socket, not transferred.
 */
static void server_listener_publish(const qsc_socket* source)
{
	if (source != NULL)
	{
		server_listener_lock();
		m_server_listener_handle = source->connection;
		m_server_listener_released = false;
		server_listener_unlock();
	}
}

/** \brief Signals and closes the published listening handle once. */
static void server_listener_release(void)
{
	qsc_socket temporary;

	qsc_memutils_clear(&temporary, sizeof(temporary));
	server_listener_lock();

	if (m_server_listener_handle != QSC_UNINITIALIZED_SOCKET)
	{
		temporary.connection = m_server_listener_handle;
		temporary.connection_status = qsc_socket_state_connected;
		(void)qsc_socket_shut_down(&temporary,
			qsc_socket_shut_down_flag_both);
		(void)qsc_socket_close_socket(&temporary);
		m_server_listener_handle = QSC_UNINITIALIZED_SOCKET;
		m_server_listener_released = true;
	}

	server_listener_unlock();
}

/** \brief Finalizes the listening socket without closing it twice.
 * \param source: [qsc_socket*] Caller-owned listener socket.
 */
static void server_listener_finish(qsc_socket* source)
{
	server_listener_lock();

	if (source != NULL)
	{
		if (m_server_listener_released == false &&
			source->connection != QSC_UNINITIALIZED_SOCKET)
		{
			(void)qsc_socket_close_socket(source);
		}
		else
		{
			source->connection = QSC_UNINITIALIZED_SOCKET;
			source->connection_status = qsc_socket_state_none;
		}
	}

	m_server_listener_handle = QSC_UNINITIALIZED_SOCKET;
	m_server_listener_released = false;
	server_listener_unlock();
}


static void server_state_initialize(qsms_kex_simplex_server_state* kss, const server_receiver_state* prcv)
{
	qsc_memutils_copy(kss->keyid, prcv->pprik->keyid, QSMS_KEYID_SIZE);
	qsc_memutils_copy(kss->sigkey, prcv->pprik->sigkey, QSMS_ASYMMETRIC_SIGNING_KEY_SIZE);
	qsc_memutils_copy(kss->verkey, prcv->pprik->verkey, QSMS_ASYMMETRIC_VERIFY_KEY_SIZE);
	qsc_memutils_clear(&prcv->pcns->rtcs, QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE);
	kss->expiration = prcv->pprik->expiration;
}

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
	size_t slen;
	qsms_errors qerr;
	uint32_t cid;

	pprcv = (server_receiver_state*)prcv;
	cid = pprcv->pcns->cid;
	qsc_memutils_copy(cadd, (const char*)pprcv->pcns->target.address, sizeof(cadd));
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
			rbuf = (uint8_t*)qsc_memutils_malloc(QSMS_HEADER_SIZE);

			if (rbuf != NULL)
			{
				plen = 0U;

				while (pprcv->pcns->target.connection_status == qsc_socket_state_connected)
				{
					mlen = 0U;
					slen = 0U;

					qsc_socket_set_last_error(qsc_socket_exception_success);
					plen = qsc_socket_peek(&pprcv->pcns->target, rbuf, QSMS_HEADER_SIZE);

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
								qsc_memutils_clear(rbuf, plen);
								qsc_socket_set_last_error(qsc_socket_exception_success);
								mlen = qsc_socket_receive(&pprcv->pcns->target, rbuf, plen, qsc_socket_receive_flag_wait_all);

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
										/* anti-dos: break on error message is conditional
										   on succesful authentication/decryption */
										if (qsms_decrypt_error_message(&qerr, pprcv->pcns, rbuf) == true)
										{
											qsms_log_system_error(qerr);
											break;
										}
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
									qsc_socket_exceptions err;

									/* An interrupted frame cannot be processed or retried. */
									if (mlen != 0U)
									{
										break;
									}

									err = qsc_socket_get_last_error();

									if (err == qsc_socket_exception_success)
									{
										/* Orderly EOF. */
										break;
									}

									if (err != qsc_socket_exception_success)
									{
										qsms_log_error(qsms_messages_receive_fail, err, cadd);

										/* fatal socket errors */
										if (err == qsc_socket_exception_circuit_reset ||
											err == qsc_socket_exception_circuit_terminated ||
											err == qsc_socket_exception_circuit_timeout ||
											err == qsc_socket_exception_dropped_connection ||
											err == qsc_socket_exception_network_failure ||
											err == qsc_socket_exception_shut_down)
										{
											qsms_log_write(qsms_messages_connection_fail, cadd);
											break;
										}
									}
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
					else if (plen > 0U && plen < QSMS_HEADER_SIZE)
					{
						qsc_async_thread_sleep(1U);
					}
					else
					{
						break;
					}
				}

				if (plen != 0U)
				{
					qsc_memutils_secure_erase(rbuf, plen);
				}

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

static qsms_errors server_start(const qsms_server_signature_key* kset,
	qsc_socket* source,
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(qsms_connection_state*))
{
	QSMS_ASSERT(kset != NULL);
	QSMS_ASSERT(source != NULL);
	QSMS_ASSERT(receive_callback != NULL);

	qsc_socket_exceptions res;
	qsms_errors qerr;

	qerr = qsms_error_none;
	qsc_async_atomic_bool_store(&m_server_pause, false);
	qsc_async_atomic_bool_store(&m_server_run, true);

	if (qsms_connections_initialize(QSMS_CONNECTIONS_MAX) == true)
	{
		while (qsc_async_atomic_bool_load(&m_server_run) == true)
		{
			qsc_socket target;

			qsc_memutils_clear(&target, sizeof(target));
			qsc_socket_server_initialize(&target);
			res = qsc_socket_accept(source, &target);

			if (res == qsc_socket_exception_success)
			{
				qsms_connection_state* cns;

				cns = qsms_connections_next();

				if (cns != NULL)
				{
					server_receiver_state* prcv;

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

						if (trcv != 0)
						{
							qsms_log_write(qsms_messages_connect_success, (const char*)cns->target.address);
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

void qsms_server_pause(void)
{
	qsc_async_atomic_bool_store(&m_server_pause, true);
}

void qsms_server_quit(void)
{
	qsc_async_atomic_bool_store(&m_server_run, false);
	server_listener_release();
}

void qsms_server_resume(void)
{
	qsc_async_atomic_bool_store(&m_server_pause, false);
}

qsms_errors qsms_server_start_ipv4(qsc_socket* source, 
	const qsms_server_signature_key* kset,
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(qsms_connection_state*))
{
	QSMS_ASSERT(kset != NULL);
	QSMS_ASSERT(receive_callback != NULL);

	qsc_ipinfo_ipv4_address addt = { 0 };
	qsc_socket_exceptions res;
	qsms_errors qerr;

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
				server_listener_publish(source);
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

	server_listener_finish(source);
	qsms_logger_dispose();

	return qerr;
}

qsms_errors qsms_server_start_ipv6(qsc_socket* source,
	const qsms_server_signature_key* kset,
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(qsms_connection_state*))
{
	QSMS_ASSERT(kset != NULL);
	QSMS_ASSERT(receive_callback != NULL);

	qsc_ipinfo_ipv6_address addt = { 0 };
	qsc_socket_exceptions res;
	qsms_errors qerr;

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
				server_listener_publish(source);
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

	server_listener_finish(source);
	qsms_logger_dispose();

	return qerr;
}
