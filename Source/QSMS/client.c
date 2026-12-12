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

#include "client.h"
#include "transport.h"
#include "kex.h"
#include "logger.h"
#include "acp.h"
#include "async.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "socketserver.h"
#include "timestamp.h"

#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
#include "ratchet_sync.h"

/*! \brief Send a complete frame on an exclusive nonblocking synchronized socket.
* \param sock: Borrowed socket in nonblocking mode.
* \param input: Readable frame of length bytes.
* \param length: Exact byte count.
* \param flag: Native send flags.
* \param started: Active ratchet stopwatch origin, zero for a new frame deadline.
* \return Length on complete transmission before deadline, zero on any failure; a prefix may have been sent.
* \warning Any short or failed transmission is terminal; never retry the frame.
*/
static size_t qsms_sync_send_all(const qsc_socket* sock, const uint8_t* input, size_t length, qsc_socket_send_flags flag, uint64_t started)
{
	struct timeval timeout;
	uint64_t start;
	uint64_t elapsed;
	uint64_t remaining;
	size_t pos;
	size_t count;
	qsc_socket_exceptions status;

	start = (started == 0U) ? qsc_timerex_stopwatch_start() : started;
	pos = 0U;

	while (start != 0U && pos < length)
	{
		elapsed = qsc_timerex_stopwatch_elapsed(start);

		if (elapsed >= QSMS_FRAME_TIMEOUT)
		{
			break;
		}

		qsc_socket_set_last_error(qsc_socket_exception_success);
		count = qsc_socket_send(sock, input + pos, length - pos, flag);

		if (count != 0U)
		{
			pos += count;
		}
		else
		{
			status = qsc_socket_get_last_error();

			if (status != qsc_socket_exception_would_block && status != qsc_socket_exception_blocking_cancelled)
			{
				break;
			}

			remaining = QSMS_FRAME_TIMEOUT - elapsed;
			timeout.tv_sec = (long)(remaining / 1000U);
			timeout.tv_usec = (long)((remaining % 1000U) * 1000U);

			if (qsc_socket_send_ready(sock, &timeout) == false)
			{
				break;
			}
		}
	}

	return (start != 0U && pos == length && qsc_timerex_stopwatch_elapsed(start) < QSMS_FRAME_TIMEOUT) ? pos : 0U;
}

#endif


/** \cond */
/*! \brief Receiver context borrowed by one worker until it is joined. */
typedef struct client_receiver_state
{
	qsms_connection_state* pcns; /*!< Session owned by the connection lifecycle. */
	void (*callback)(qsms_connection_state*, const uint8_t*, size_t); /*!< Borrowed callback; data and session pointers valid during invocation only. */
} client_receiver_state;

/*! \brief Receiver context borrowed by one worker until it is joined. */
typedef struct listener_receiver_state
{
	qsms_connection_state* pcns; /*!< Session owned by the connection lifecycle. */
	void (*callback)(qsms_connection_state*, const uint8_t*, size_t); /*!< Borrowed callback; data and session pointers valid during invocation only. */
} listener_receiver_state;

/*! \brief Listener worker arguments. */
typedef struct listener_receive_loop_args
{
	listener_receiver_state* prcv; /*!< Borrowed receiver context, retained until worker join. */
} listener_receive_loop_args;
/** \endcond */

#if defined(QSMS_ASYMMETRIC_RATCHET)
/** \cond */
/*! \brief Authenticated asymmetric ratchet request payload size. */
#define QSMS_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE (QSMS_ASYMMETRIC_PUBLIC_KEY_SIZE + QSMS_ASYMMETRIC_SIGNATURE_SIZE + QSMS_SIMPLEX_HASH_SIZE + QSMS_SIMPLEX_MACTAG_SIZE)
/*! \brief Complete asymmetric ratchet request frame size. */
#define QSMS_ASYMMETRIC_RATCHET_REQUEST_PACKET_SIZE (QSMS_HEADER_SIZE + QSMS_ASYMMETRIC_PUBLIC_KEY_SIZE + QSMS_ASYMMETRIC_SIGNATURE_SIZE + QSMS_SIMPLEX_HASH_SIZE + QSMS_SIMPLEX_MACTAG_SIZE)
/*! \brief Authenticated asymmetric ratchet response payload size. */
#define QSMS_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE (QSMS_ASYMMETRIC_CIPHER_TEXT_SIZE + QSMS_ASYMMETRIC_SIGNATURE_SIZE + QSMS_SIMPLEX_HASH_SIZE + QSMS_SIMPLEX_MACTAG_SIZE)
/*! \brief Complete asymmetric ratchet response frame size. */
#define QSMS_ASYMMETRIC_RATCHET_RESPONSE_PACKET_SIZE (QSMS_HEADER_SIZE + QSMS_ASYMMETRIC_CIPHER_TEXT_SIZE + QSMS_ASYMMETRIC_SIGNATURE_SIZE + QSMS_SIMPLEX_HASH_SIZE + QSMS_SIMPLEX_MACTAG_SIZE)

/** \endcond */
#endif

/* Private Functions */

/** \cond */
/*! \brief Initialize initiator handshake and directional session state.
* \param kcs: Writable handshake state.
* \param cns: Exclusive writable session state.
* \param pubk: Borrowed trusted server verification record.
*/
static void client_simplex_state_initialize(qsms_kex_simplex_client_state* kcs, qsms_connection_state* cns, const qsms_client_verification_key* pubk)
{
	qsc_memutils_copy(kcs->keyid, pubk->keyid, QSMS_KEYID_SIZE);
	qsc_memutils_copy(kcs->verkey, pubk->verkey, QSMS_ASYMMETRIC_VERIFY_KEY_SIZE);
	qsc_memutils_clear(cns->rtcs, QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE);
	kcs->expiration = pubk->expiration;
	cns->target.instance = qsc_acp_uint32();
	qsc_rcs_dispose(&cns->rxcpr);
	qsc_rcs_dispose(&cns->txcpr);
	cns->receiver = false;
	cns->exflag = qsms_flag_none;
	cns->cid = 0U;
	cns->rxseq = 0U;
	cns->txseq = 0U;
}

/*! \brief Initialize responder handshake and directional session state.
* \param kss: Writable handshake state.
* \param rcv: Borrowed receiver context with exclusive session state.
* \param kset: Borrowed local signing identity.
*/
static void listener_simplex_state_initialize(qsms_kex_simplex_server_state* kss, listener_receiver_state* rcv, const qsms_server_signature_key* kset)
{
	qsc_memutils_copy(kss->keyid, kset->keyid, QSMS_KEYID_SIZE);
	qsc_memutils_copy(kss->sigkey, kset->sigkey, QSMS_ASYMMETRIC_SIGNING_KEY_SIZE);
	qsc_memutils_copy(kss->verkey, kset->verkey, QSMS_ASYMMETRIC_VERIFY_KEY_SIZE);
	kss->expiration = kset->expiration;
	qsc_memutils_clear((uint8_t*)&rcv->pcns->rxcpr, sizeof(qsc_rcs_state));
	qsc_memutils_clear((uint8_t*)&rcv->pcns->txcpr, sizeof(qsc_rcs_state));
	qsc_memutils_clear(&rcv->pcns->rtcs, QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE);
	rcv->pcns->receiver = true;
	rcv->pcns->exflag = qsms_flag_none;
	rcv->pcns->cid = 0U;
	rcv->pcns->rxseq = 0U;
	rcv->pcns->txseq = 0U;
}

/*! \brief Derive and install directional cipher states and the next ratchet state.
* \param cns: Exclusive session state; both peers must be quiescent.
* \param secret: Readable ratchet input of seclen bytes.
* \param seclen: Ratchet input length in bytes.
*/
static void symmetric_ratchet(qsms_connection_state* cns, const uint8_t* secret, size_t seclen)
{
	qsc_keccak_state kstate = { 0 };
	qsc_rcs_keyparams kp = { 0 };
	uint8_t prnd[QSC_KECCAK_256_RATE] = { 0U };

	/* re-key the ciphers using the token, ratchet key, and configuration name */
	qsc_cshake_initialize(&kstate, qsc_keccak_rate_256, secret, seclen, (const uint8_t*)QSMS_CONFIG_STRING, QSMS_CONFIG_SIZE, cns->rtcs, QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE);
	/* re-key the ciphers using the symmetric ratchet key */
	qsc_cshake_squeezeblocks(&kstate, qsc_keccak_rate_256, prnd, 1U);

	if (cns->receiver == true)
	{
		/* initialize for decryption, and raise client channel rx */
		kp.key = prnd;
		kp.keylen = QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qsc_rcs_initialize(&cns->rxcpr, &kp, false);

		/* initialize for encryption, and raise client channel tx */
		kp.key = prnd + QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE + QSMS_NONCE_SIZE;
		kp.keylen = QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE + QSMS_NONCE_SIZE + QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qsc_rcs_initialize(&cns->txcpr, &kp, true);
	}
	else
	{
		/* initialize for encryption, and raise tx */
		kp.key = prnd;
		kp.keylen = QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qsc_rcs_initialize(&cns->txcpr, &kp, true);

		/* initialize decryption, and raise rx */
		kp.key = prnd + QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE + QSMS_NONCE_SIZE;
		kp.keylen = QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE + QSMS_NONCE_SIZE + QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qsc_rcs_initialize(&cns->rxcpr, &kp, false);
	}

	/* permute key state and store next key */
	qsc_keccak_permute(&kstate, QSC_KECCAK_PERMUTATION_ROUNDS);
	qsc_memutils_copy(cns->rtcs, (uint8_t*)kstate.state, QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE);
	/* erase the key array */
	qsc_memutils_secure_erase(prnd, sizeof(prnd));
	qsc_memutils_secure_erase((uint8_t*)&kp, sizeof(qsc_rcs_keyparams));
	qsc_memutils_secure_erase(&kstate, sizeof(qsc_keccak_state));
}

/*! \brief Authenticate a symmetric ratchet request and update session state.
* \param cns: Exclusive established session.
* \param packetin: Borrowed complete control packet and its accessible payload.
* \return True on successful processing; false requires session termination.
*/
static bool symmetric_ratchet_response(qsms_connection_state* cns, const qsms_network_packet* packetin)
{
	uint8_t rkey[QSMS_RTOK_SIZE] = { 0U };
	uint8_t shdr[QSMS_HEADER_SIZE] = { 0U };
	size_t mlen;
	bool res;

	res = false;

	if (cns->exflag == qsms_flag_session_established && packetin->flag == qsms_flag_symmetric_ratchet_request &&
		packetin->pmessage != NULL && packetin->sequence == cns->rxseq + 1U &&
		packetin->msglen == (uint32_t)(QSMS_RTOK_SIZE + QSMS_SIMPLEX_MACTAG_SIZE) && qsms_packet_time_valid(packetin) == true)
	{
		/* serialize the header and add it to the ciphers associated data */
		qsms_packet_header_serialize(packetin, shdr);
		qsc_rcs_set_associated(&cns->rxcpr, shdr, QSMS_HEADER_SIZE);
		mlen = packetin->msglen - (size_t)QSMS_SIMPLEX_MACTAG_SIZE;

		/* authenticate then decrypt the data */
		if (qsc_rcs_transform(&cns->rxcpr, rkey, packetin->pmessage, mlen) == true)
		{
			cns->rxseq += 1U;
			/* inject into key state */
			symmetric_ratchet(cns, rkey, sizeof(rkey));
			res = true;
		}
	}

	qsc_memutils_secure_erase(rkey, sizeof(rkey));
	qsc_memutils_clear(shdr, sizeof(shdr));

	return res;
}

/*! \brief Dispose the receiver-owned connection state.
* \param prcv: Borrowed receiver context; no concurrent use of disposed state.
*/
static void client_connection_dispose(client_receiver_state* prcv)
{
	/* The calling thread owns final socket closure and state disposal. */
	qsms_connection_close(prcv->pcns, qsms_error_none, false);
	qsms_connection_state_dispose(prcv->pcns);
}

/*! \brief Receive and process frames on the client receiver thread.
* \param prcv: Borrowed client receiver context, retained until worker join.
*/
static void client_receive_loop(void* prcv)
{
	QSMS_ASSERT(prcv != NULL);

	qsms_network_packet pkt = { 0 };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0 };
	client_receiver_state* pprcv;
	uint8_t* rbuf;
	size_t mlen;
	size_t plen;
	size_t capacity;
	uint64_t frame_start;
	size_t slen;
	qsms_errors qerr;

	pprcv = (client_receiver_state*)prcv;
	qsc_memutils_copy(cadd, (const char*)pprcv->pcns->target.address, sizeof(cadd));

	capacity = QSMS_HEADER_SIZE;
	rbuf = (uint8_t*)qsc_memutils_malloc(capacity);

	if (rbuf != NULL)
	{
		while (pprcv->pcns->target.connection_status == qsc_socket_state_connected)
		{
			mlen = 0U;
			slen = 0U;
			qsc_memutils_clear(rbuf, QSMS_HEADER_SIZE);

			plen = qsms_transport_header(&pprcv->pcns->target, rbuf, &frame_start);

			if (plen == QSMS_HEADER_SIZE)
			{
				qsms_packet_header_deserialize(rbuf, &pkt);

				if (pkt.msglen > 0U && pkt.msglen <= QSMS_MESSAGE_MAX)
				{
					uint8_t* rtmp;

					plen = pkt.msglen + QSMS_HEADER_SIZE;
					rtmp = (uint8_t*)qsc_memutils_realloc(rbuf, plen);

					if (rtmp == NULL)
					{
						qsms_log_write(qsms_messages_allocate_fail, cadd);
						break;
					}

					{
						rbuf = rtmp;
						capacity = plen;
						mlen = (qsms_transport_receive(&pprcv->pcns->target, rbuf + QSMS_HEADER_SIZE, plen - QSMS_HEADER_SIZE, frame_start) == true) ? plen : 0U;

						if (mlen == plen)
						{
							qsms_packet_header_deserialize(rbuf, &pkt);
							pkt.pmessage = rbuf + QSMS_HEADER_SIZE;

							if (pkt.flag == qsms_flag_encrypted_message)
							{
								uint8_t* rmsg;

								slen = pkt.msglen;

								if (pkt.msglen > QSMS_SIMPLEX_MACTAG_SIZE)
								{
									slen -= QSMS_SIMPLEX_MACTAG_SIZE;
									rmsg = (uint8_t*)qsc_memutils_malloc(slen);

									if (rmsg != NULL)
									{
										qsc_memutils_clear(rmsg, slen);
										qerr = qsms_packet_decrypt(pprcv->pcns, rmsg, &mlen, &pkt);

										if (qerr == qsms_error_none)
										{
											pprcv->callback(pprcv->pcns, rmsg, mlen);
										}
										else
										{
											/* close the connection on authentication failure */
											qsms_log_write(qsms_messages_decryption_fail, cadd);
											qsc_memutils_secure_erase(rmsg, slen);
											qsc_memutils_alloc_free(rmsg);
											break;
										}

										qsc_memutils_secure_erase(rmsg, slen);
										qsc_memutils_alloc_free(rmsg);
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
									/* close the connection on receive failure */
									qsms_log_write(qsms_messages_receive_fail, cadd);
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
							else if (pkt.flag == qsms_flag_symmetric_ratchet_request)
							{
								if (symmetric_ratchet_response(pprcv->pcns, &pkt) == false)
								{
									/* symmetric ratchet authentication failed */
									qsms_log_write(qsms_messages_symmetric_ratchet, (const char*)pprcv->pcns->target.address);
									break;
								}
							}
							else
							{
								/* An unknown packet flag is a protocol error. */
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
				qsms_log_write(qsms_messages_receive_fail, cadd);
				break;
			}
			
			qsc_memutils_secure_erase(rbuf, capacity);
		}

		qsc_memutils_secure_erase(rbuf, capacity);
		qsc_memutils_alloc_free(rbuf);
	}
	else
	{
		qsms_log_write(qsms_messages_allocate_fail, cadd);
	}

	(void)qsc_socket_shut_down(&pprcv->pcns->target, qsc_socket_shut_down_flag_both);
}

/*! \brief Receive and process frames on the listener receiver thread.
* \param prcv: Borrowed listener receiver context, retained until worker join.
*/
static void listener_receive_loop(listener_receiver_state* prcv)
{
	QSMS_ASSERT(prcv != NULL);

	qsms_network_packet pkt = { 0 };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0 };
	uint8_t* rbuf;
	size_t mlen;
	size_t plen;
	size_t capacity;
	uint64_t frame_start;
	size_t slen;
	qsms_errors qerr;

	qsc_memutils_copy(cadd, (const char*)prcv->pcns->target.address, sizeof(cadd));

	capacity = QSMS_HEADER_SIZE;
	rbuf = (uint8_t*)qsc_memutils_malloc(capacity);

	if (rbuf != NULL)
	{
		while (prcv->pcns->target.connection_status == qsc_socket_state_connected)
		{
			mlen = 0U;
			slen = 0U;
			qsc_memutils_clear(rbuf, QSMS_HEADER_SIZE);

			plen = qsms_transport_header(&prcv->pcns->target, rbuf, &frame_start);

			if (plen == QSMS_HEADER_SIZE)
			{
				qsms_packet_header_deserialize(rbuf, &pkt);

				if (pkt.msglen > 0U && pkt.msglen <= QSMS_MESSAGE_MAX)
				{
					uint8_t* rtmp;

					plen = pkt.msglen + QSMS_HEADER_SIZE;
					rtmp = (uint8_t*)qsc_memutils_realloc(rbuf, plen);

					if (rtmp == NULL)
					{
						qsms_log_write(qsms_messages_allocate_fail, cadd);
						break;
					}

					{
						rbuf = rtmp;
						capacity = plen;
						mlen = (qsms_transport_receive(&prcv->pcns->target, rbuf + QSMS_HEADER_SIZE, plen - QSMS_HEADER_SIZE, frame_start) == true) ? plen : 0U;

						if (mlen == plen)
						{
							qsms_packet_header_deserialize(rbuf, &pkt);
							pkt.pmessage = rbuf + QSMS_HEADER_SIZE;

							if (pkt.flag == qsms_flag_encrypted_message)
							{
								uint8_t* rmsg;

								if (pkt.msglen <= QSMS_SIMPLEX_MACTAG_SIZE)
								{
									qsms_log_write(qsms_messages_receive_fail, cadd);
									break;
								}

								slen = pkt.msglen - QSMS_SIMPLEX_MACTAG_SIZE;
								rmsg = (uint8_t*)qsc_memutils_malloc(slen);

								if (rmsg != NULL)
								{
									qsc_memutils_clear(rmsg, slen);
									qerr = qsms_packet_decrypt(prcv->pcns, rmsg, &mlen, &pkt);

									if (qerr == qsms_error_none)
									{
										prcv->callback(prcv->pcns, rmsg, mlen);
									}
									else
									{
										/* close the connection on authentication failure */
										qsms_log_write(qsms_messages_decryption_fail, cadd);
										qsc_memutils_secure_erase(rmsg, slen);
										qsc_memutils_alloc_free(rmsg);
										break;
									}

									qsc_memutils_clear(rmsg, slen);
									qsc_memutils_alloc_free(rmsg);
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
								if (qsms_decrypt_error_message(&qerr, prcv->pcns, rbuf) == true)
								{
									qsms_log_system_error(qerr);
								}

								break;
							}
							else if (pkt.flag == qsms_flag_symmetric_ratchet_request)
							{
								if (symmetric_ratchet_response(prcv->pcns, &pkt) == false)
								{
									qsms_log_write(qsms_messages_keepalive_timeout, (const char*)prcv->pcns->target.address);
									break;
								}
							}
							else
							{
								/* An unknown packet flag is a protocol error. */
								qsms_log_write(qsms_messages_receive_fail, cadd);
								break;
							}
						}
						else
						{
							qsms_log_write(qsms_messages_receive_fail, cadd);
							break;
						}

						qsc_memutils_secure_erase(rbuf, capacity);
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
				qsms_log_write(qsms_messages_receive_fail, cadd);
				break;
			}
		}

		qsc_memutils_secure_erase(rbuf, capacity);
		qsc_memutils_alloc_free(rbuf);
	}
	else
	{
		qsms_log_write(qsms_messages_allocate_fail, cadd);
	}

	(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
}

/*! \brief Dispatch the listener receiver thread entry.
* \param state: Borrowed listener thread arguments.
*/
static void listener_receive_loop_wrapper(void* state)
{
	listener_receive_loop_args* args = (listener_receive_loop_args*)state;

	if (args != NULL)
	{
		listener_receive_loop(args->prcv);
	}
}

/*! \brief Perform responder key exchange and manage the session callbacks.
* \param kset: Borrowed signing identity.
* \param prcv: Borrowed listener receiver context.
* \param send_func: Borrowed application send callback; must return cooperatively.
* \return Protocol status; nonzero on failure.
*/
static qsms_errors listener_simplex_start(const qsms_server_signature_key* kset, 
	listener_receiver_state* prcv, 
	void (*send_func)(qsms_connection_state*))
{
	QSMS_ASSERT(kset != NULL);
	QSMS_ASSERT(prcv != NULL);
	QSMS_ASSERT(send_func != NULL);

	listener_receive_loop_args largs = { 0 };
	qsms_kex_simplex_server_state* pkss;
	qsc_thread trcv;
	qsms_errors qerr;

	qerr = qsms_error_memory_allocation;
	pkss = (qsms_kex_simplex_server_state*)qsc_memutils_malloc(sizeof(qsms_kex_simplex_server_state));

	if (pkss != NULL)
	{
		qsc_memutils_clear((uint8_t*)pkss, sizeof(qsms_kex_simplex_server_state));

		/* initialize the kex */
		listener_simplex_state_initialize(pkss, prcv, kset);
		qerr = qsms_kex_simplex_server_key_exchange(pkss, prcv->pcns);

		qsc_memutils_secure_erase((uint8_t*)pkss, sizeof(qsms_kex_simplex_server_state));
		qsc_memutils_alloc_free(pkss);
		pkss = NULL;

		if (qerr == qsms_error_none)
		{
			/* initialize the receiver loop on a new thread */
			largs.prcv = prcv;
			trcv = qsc_async_thread_create(&listener_receive_loop_wrapper, &largs);

			if (trcv != 0)
			{
				/* The sender owns the socket until the receiver has exited. */
				send_func(prcv->pcns);
				(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
				qsc_async_thread_wait(trcv);
			}
			else
			{
				qerr = qsms_error_memory_allocation;
				qsms_log_message(qsms_messages_allocate_fail);
			}
		}
	}

	return qerr;
}
/** \endcond */

/* Public Functions */

/**
  * \brief Send a symmetric key-ratchet request to the remote host.
  *
  * \details
  * This function initiates a symmetric key ratchet process in an ongoing QSMS session. By periodically
  * updating the symmetric session keys, it maintains forward secrecy and ensures that any compromise
  * of past keys does not affect the security of future communications.
  *
  * \param cns A pointer to the current QSMS connection state structure.
  *
  * \return Returns true if the symmetric ratchet request was successfully sent, otherwise false.
  * \warning Only use with quiescent traffic in both directions and a ratchet-capable peer. The multi-client server does not support this operation.
*/
bool qsms_simplex_send_symmetric_ratchet_request(qsms_connection_state* cns)
{
#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
	/* Old direct ratchet entry points are not safe under the synchronized owner. */
	return false;
#endif
	QSMS_ASSERT(cns != NULL);

	size_t plen;
	size_t slen;
	bool res;

	res = false;

	if (cns != NULL && cns->exflag == qsms_flag_session_established)
	{
		qsms_network_packet pkt = { 0 };
		uint8_t pmsg[QSMS_RTOK_SIZE + QSMS_SIMPLEX_MACTAG_SIZE] = { 0U };
		uint8_t rkey[QSMS_RTOK_SIZE] = { 0U };

		/* generate the token key */
		if (qsc_acp_generate(rkey, sizeof(rkey)) == true)
		{
			uint8_t shdr[QSMS_HEADER_SIZE] = { 0U };
			uint8_t spct[QSMS_HEADER_SIZE + QSMS_RTOK_SIZE + QSMS_SIMPLEX_MACTAG_SIZE] = { 0U };

			cns->txseq += 1U;
			pkt.pmessage = pmsg;
			pkt.flag = qsms_flag_symmetric_ratchet_request;
			pkt.msglen = QSMS_RTOK_SIZE + QSMS_SIMPLEX_MACTAG_SIZE;
			pkt.sequence = cns->txseq;
			qsms_packet_set_utc_time(&pkt);

			/* serialize the header and add it to the ciphers associated data */
			qsms_packet_header_serialize(&pkt, shdr);
			qsc_rcs_set_associated(&cns->txcpr, shdr, QSMS_HEADER_SIZE);
			/* encrypt the message */
			if (qsc_rcs_transform(&cns->txcpr, pkt.pmessage, rkey, sizeof(rkey)) == false)
			{
				cns->exflag = qsms_flag_none;
				qsc_memutils_secure_erase(rkey, sizeof(rkey));
				qsc_memutils_secure_erase(pmsg, sizeof(pmsg));
				return false;
			}

			/* convert the packet to bytes */
			plen = qsms_packet_to_stream(&pkt, spct);

			/* send the ratchet request */
			slen = qsc_socket_send_all(&cns->target, spct, plen, qsc_socket_send_flag_none);

			if (slen == plen)
			{
				symmetric_ratchet(cns, rkey, sizeof(rkey));
				res = true;
			}
			else
			{
				cns->exflag = qsms_flag_none;
				(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
			}

			qsc_memutils_clear(shdr, sizeof(shdr));
			qsc_memutils_clear(spct, sizeof(spct));
		}

		qsc_memutils_secure_erase(pmsg, sizeof(pmsg));
		qsc_memutils_secure_erase(rkey, sizeof(rkey));
	}

	return res;
}

/**
 * \brief Connect to a remote server over IPv4 and perform the Simplex key exchange.
 *
 * \details
 * This function establishes a connection to a remote server using its IPv4 address and initiates the Simplex
 * key exchange protocol. In the Simplex protocol, the client typically verifies the server's authenticity
 * using its own public signature verification key. The function sets up the connection and employs the specified
 * callback functions for sending and receiving messages.
 *
 * \param pubk [const] A pointer to the client's public signature verification key.
 * \param address [const] A pointer to the IPv4 address information structure of the server.
 * \param port The QSMS application port number (typically defined by QSMS_SERVER_PORT).
 * \param send_func A pointer to the send callback function that manages the message transmission loop.
 * \param receive_callback A pointer to the receive callback function that processes incoming data from the server.
 *
 * \return Returns a value of type \c qsms_errors representing the outcome of the connection and key exchange process.
 */
qsms_errors qsms_client_simplex_connect_ipv4(const qsms_client_verification_key* pubk, 
	const qsc_ipinfo_ipv4_address* address, uint16_t port, 
	void (*send_func)(qsms_connection_state*), 
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t))
{
#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
	/* Legacy callbacks bypass the exclusive synchronized owner. */
	return qsms_error_invalid_request;
#endif
	QSMS_ASSERT(pubk != NULL);
	QSMS_ASSERT(address != NULL);
	QSMS_ASSERT(send_func != NULL);
	QSMS_ASSERT(receive_callback != NULL);

	qsms_kex_simplex_client_state* kcs;
	client_receiver_state* prcv;
	qsc_thread trcv;
	qsc_socket_exceptions serr;
	qsms_errors qerr;

	kcs = NULL;
	prcv = NULL;
	qsms_logger_initialize(NULL);

	if (pubk != NULL && address != NULL && send_func != NULL && receive_callback != NULL)
	{
		kcs = (qsms_kex_simplex_client_state*)qsc_memutils_malloc(sizeof(qsms_kex_simplex_client_state));

		if (kcs != NULL)
		{
			qsc_memutils_clear(kcs, sizeof(qsms_kex_simplex_client_state));
			prcv = (client_receiver_state*)qsc_memutils_malloc(sizeof(client_receiver_state));

			if (prcv != NULL)
			{
				qsc_memutils_clear(prcv, sizeof(client_receiver_state));

				prcv->pcns = (qsms_connection_state*)qsc_memutils_malloc(sizeof(qsms_connection_state));

				if (prcv->pcns != NULL)
				{
					qsc_memutils_clear(prcv->pcns, sizeof(qsms_connection_state));
					prcv->callback = receive_callback;
					qsc_socket_client_initialize(&prcv->pcns->target);

					serr = qsc_socket_client_connect_ipv4(&prcv->pcns->target, address, port);

					if (serr == qsc_socket_exception_success)
					{
						/* initialize the client */
						client_simplex_state_initialize(kcs, prcv->pcns, pubk);
						/* perform the simplex key exchange */
						qerr = qsms_kex_simplex_client_key_exchange(kcs, prcv->pcns);

						/* clear the kex state */
						qsc_memutils_secure_erase((uint8_t*)kcs, sizeof(qsms_kex_simplex_client_state));
						qsc_memutils_alloc_free(kcs);
						kcs = NULL;

						if (qerr == qsms_error_none)
						{
							/* start the receive loop on a new thread */
							trcv = qsc_async_thread_create(&client_receive_loop, prcv);

							if (trcv != 0)
							{
								send_func(prcv->pcns);
								(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
								qsc_async_thread_wait(trcv);
							}
							else
							{
								qerr = qsms_error_memory_allocation;
								qsms_log_message(qsms_messages_allocate_fail);
							}
						}
						else
						{
							qsms_log_write(qsms_messages_kex_fail, (const char*)prcv->pcns->target.address);
							qerr = qsms_error_exchange_failure;
						}


					}
					else
					{
						qsms_log_write(qsms_messages_kex_fail, (const char*)prcv->pcns->target.address);
						qerr = qsms_error_connection_failure;
					}

												
					/* dispose of the state */
					client_connection_dispose(prcv);
					qsc_memutils_secure_erase(prcv->pcns, sizeof(qsms_connection_state));
					qsc_memutils_alloc_free(prcv->pcns);
					prcv->pcns = NULL;
				}
				else
				{
					qsms_log_message(qsms_messages_allocate_fail);
					qerr = qsms_error_memory_allocation;
				}

				qsc_memutils_alloc_free(prcv);
				prcv = NULL;
			}
			else
			{
				qsms_log_message(qsms_messages_allocate_fail);
				qerr = qsms_error_memory_allocation;
			}

			if (kcs != NULL)
			{
				qsc_memutils_alloc_free(kcs);
				kcs = NULL;
			}
		}
		else
		{
			qsms_log_message(qsms_messages_allocate_fail);
			qerr = qsms_error_memory_allocation;
		}
	}
	else
	{
		qsms_log_message(qsms_messages_invalid_request);
		qerr = qsms_error_invalid_input;
	}

	return qerr;
}

/**
 * \brief Connect to a remote server over IPv6 and perform the Simplex key exchange.
 *
 * \details
 * This function establishes a connection to a remote server using its IPv6 address and initiates the Simplex
 * key exchange protocol. It leverages the client's public signature verification key to verify the server's identity.
 * Callback functions are provided to handle the data flow over the established connection.
 *
 * \param pubk [const] A pointer to the client's public signature verification key.
 * \param address [const] A pointer to the IPv6 address information structure of the server.
 * \param port The QSMS application port number (typically defined by QSMS_SERVER_PORT).
 * \param send_func A pointer to the send callback function responsible for handling outgoing messages.
 * \param receive_callback A pointer to the receive callback function that processes incoming server data.
 *
 * \return Returns a value of type \c qsms_errors indicating the status of the connection and key exchange.
 */
qsms_errors qsms_client_simplex_connect_ipv6(const qsms_client_verification_key* pubk, 
	const qsc_ipinfo_ipv6_address* address, uint16_t port, 
	void (*send_func)(qsms_connection_state*), 
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t))
{
#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
	/* Legacy callbacks bypass the exclusive synchronized owner. */
	return qsms_error_invalid_request;
#endif
	QSMS_ASSERT(pubk != NULL);
	QSMS_ASSERT(address != NULL);
	QSMS_ASSERT(send_func != NULL);
	QSMS_ASSERT(receive_callback != NULL);

	qsms_kex_simplex_client_state* kcs;
	client_receiver_state* prcv;
	qsc_thread trcv;
	qsc_socket_exceptions serr;
	qsms_errors qerr;

	kcs = NULL;
	prcv = NULL;
	qsms_logger_initialize(NULL);

	if (pubk != NULL && address != NULL && send_func != NULL && receive_callback != NULL)
	{
		kcs = (qsms_kex_simplex_client_state*)qsc_memutils_malloc(sizeof(qsms_kex_simplex_client_state));

		if (kcs != NULL)
		{
			qsc_memutils_clear(kcs, sizeof(qsms_kex_simplex_client_state));
			prcv = (client_receiver_state*)qsc_memutils_malloc(sizeof(client_receiver_state));

			if (prcv != NULL)
			{
				qsc_memutils_clear(prcv, sizeof(client_receiver_state));

				prcv->pcns = (qsms_connection_state*)qsc_memutils_malloc(sizeof(qsms_connection_state));

				if (prcv->pcns != NULL)
				{
					qsc_memutils_clear(prcv->pcns, sizeof(qsms_connection_state));
					prcv->callback = receive_callback;
					qsc_socket_client_initialize(&prcv->pcns->target);

					serr = qsc_socket_client_connect_ipv6(&prcv->pcns->target, address, port);

					if (serr == qsc_socket_exception_success)
					{
						/* initialize the client */
						client_simplex_state_initialize(kcs, prcv->pcns, pubk);
						/* perform the simplex key exchange */
						qerr = qsms_kex_simplex_client_key_exchange(kcs, prcv->pcns);

						/* clear the kex state */
						qsc_memutils_secure_erase((uint8_t*)kcs, sizeof(qsms_kex_simplex_client_state));
						qsc_memutils_alloc_free(kcs);
						kcs = NULL;

						if (qerr == qsms_error_none)
						{
							/* start the receive loop on a new thread */
							trcv = qsc_async_thread_create(&client_receive_loop, prcv);

							if (trcv != 0)
							{
								send_func(prcv->pcns);
								(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
								qsc_async_thread_wait(trcv);
							}
							else
							{
								qerr = qsms_error_memory_allocation;
								qsms_log_message(qsms_messages_allocate_fail);
							}
						}
						else
						{
							qsms_log_write(qsms_messages_kex_fail, (const char*)prcv->pcns->target.address);
							qerr = qsms_error_exchange_failure;
						}


					}
					else
					{
						qsms_log_write(qsms_messages_kex_fail, (const char*)prcv->pcns->target.address);
						qerr = qsms_error_connection_failure;
					}

												
					/* dispose of the state */
					client_connection_dispose(prcv);
					qsc_memutils_secure_erase(prcv->pcns, sizeof(qsms_connection_state));
					qsc_memutils_alloc_free(prcv->pcns);
					prcv->pcns = NULL;
				}
				else
				{
					qsms_log_message(qsms_messages_allocate_fail);
					qerr = qsms_error_memory_allocation;
				}

				qsc_memutils_alloc_free(prcv);
				prcv = NULL;
			}
			else
			{
				qsms_log_message(qsms_messages_allocate_fail);
				qerr = qsms_error_memory_allocation;
			}

			if (kcs != NULL)
			{
				qsc_memutils_alloc_free(kcs);
				kcs = NULL;
			}
		}
		else
		{
			qsms_log_message(qsms_messages_allocate_fail);
			qerr = qsms_error_memory_allocation;
		}
	}
	else
	{
		qsms_log_message(qsms_messages_invalid_request);
		qerr = qsms_error_invalid_input;
	}

	return qerr;
}

/**
 * \brief Start the server in Simplex mode over IPv4 and listen for client connections.
 *
 * \details
 * This function initiates a network listener on the IPv4 interface to wait for incoming client connections.
 * Upon a client connection, it executes the Simplex key exchange protocol, establishing a secure channel for
 * subsequent communications. The connected socket and QSMS connection state are delivered to the specified
 * callback functions.
 *
 * \param kset [const] A pointer to the QSMS server signature key used for signing and authenticating messages.
 * \param send_func A pointer to the send callback function that manages the transmission of messages.
 * \param receive_callback A pointer to the receive callback function that processes incoming client data.
 *
 * \return Returns a value of type \c qsms_errors representing the result of initializing the listener and key exchange.
 */
qsms_errors qsms_client_simplex_listen_ipv4(const qsms_server_signature_key* kset, 
	void (*send_func)(qsms_connection_state*), 
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t))
{
#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
	/* Legacy callbacks bypass the exclusive synchronized owner. */
	return qsms_error_invalid_request;
#endif
	QSMS_ASSERT(kset != NULL);
	QSMS_ASSERT(send_func != NULL);
	QSMS_ASSERT(receive_callback != NULL);

	qsc_ipinfo_ipv4_address addt = { 0 };
	listener_receiver_state* prcv;
	qsc_socket srvs;
	qsc_socket_exceptions serr;
	qsms_errors qerr;
	qsms_logger_initialize(NULL);

	prcv = NULL;

	if (kset != NULL && send_func != NULL && receive_callback != NULL)
	{
		prcv = (listener_receiver_state*)qsc_memutils_malloc(sizeof(listener_receiver_state));

		if (prcv != NULL)
		{
			prcv->pcns = (qsms_connection_state*)qsc_memutils_malloc(sizeof(qsms_connection_state));

			if (prcv->pcns != NULL)
			{
				prcv->callback = receive_callback;
				qsc_memutils_clear((uint8_t*)prcv->pcns, sizeof(qsms_connection_state));

				addt = qsc_ipinfo_ipv4_address_any();
				qsc_socket_server_initialize(&prcv->pcns->target);
				qsc_socket_server_initialize(&srvs);

				serr = qsc_socket_server_listen_ipv4(&srvs, &prcv->pcns->target, &addt, QSMS_SERVER_PORT);

				if (serr == qsc_socket_exception_success)
				{
					qerr = listener_simplex_start(kset, prcv, send_func);
				}
				else
				{
					qsms_log_message(qsms_messages_connection_fail);
					qerr = qsms_error_connection_failure;
				}

				(void)qsc_socket_close_socket(&srvs);
			}
			else
			{
				qsms_log_message(qsms_messages_allocate_fail);
				qerr = qsms_error_memory_allocation;
			}
		}
		else
		{
			qsms_log_message(qsms_messages_allocate_fail);
			qerr = qsms_error_memory_allocation;
		}
	}
	else
	{
		qsms_log_message(qsms_messages_invalid_request);
		qerr = qsms_error_invalid_input;
	}

	if (prcv != NULL)
	{
		if (prcv->pcns != NULL)
		{
			qsms_connection_close(prcv->pcns, qsms_error_none, false);
			qsms_connection_state_dispose(prcv->pcns);
			qsc_memutils_secure_erase(prcv->pcns, sizeof(qsms_connection_state));
			qsc_memutils_alloc_free(prcv->pcns);
			prcv->pcns = NULL;
		}

		prcv->callback = NULL;
		qsc_memutils_alloc_free(prcv);
		prcv = NULL;
	}

	return qerr;
}

/**
 * \brief Start the server in Simplex mode over IPv6 and listen for client connections.
 *
 * \details
 * This function sets up a network listener on the IPv6 interface to accept incoming client connections.
 * Once a connection is established, the Simplex key exchange protocol is executed to create a secure
 * communication channel. The function utilizes the provided callback functions to handle sending and receiving data.
 *
 * \param kset [const] A pointer to the QSMS server signature key used for message signing and authentication.
 * \param send_func A pointer to the send callback function responsible for outgoing message management.
 * \param receive_callback A pointer to the receive callback function that processes data received from clients.
 *
 * \return Returns a value of type \c qsms_errors indicating the success or failure of the listener setup and key exchange.
 */
qsms_errors qsms_client_simplex_listen_ipv6(const qsms_server_signature_key* kset, 
	void (*send_func)(qsms_connection_state*), 
	void (*receive_callback)(qsms_connection_state*, const uint8_t*, size_t))
{
#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
	/* Legacy callbacks bypass the exclusive synchronized owner. */
	return qsms_error_invalid_request;
#endif
	QSMS_ASSERT(kset != NULL);
	QSMS_ASSERT(send_func != NULL);
	QSMS_ASSERT(receive_callback != NULL);

	qsc_ipinfo_ipv6_address addt = { 0 };
	listener_receiver_state* prcv;
	qsc_socket srvs;
	qsc_socket_exceptions serr;
	qsms_errors qerr;

	qsms_logger_initialize(NULL);
	prcv = NULL;

	if (kset != NULL && send_func != NULL && receive_callback != NULL)
	{
		prcv = (listener_receiver_state*)qsc_memutils_malloc(sizeof(listener_receiver_state));

		if (prcv != NULL)
		{
			prcv->pcns = (qsms_connection_state*)qsc_memutils_malloc(sizeof(qsms_connection_state));

			if (prcv->pcns != NULL)
			{
				prcv->callback = receive_callback;
				qsc_memutils_clear((uint8_t*)prcv->pcns, sizeof(qsms_connection_state));

				addt = qsc_ipinfo_ipv6_address_any();
				qsc_socket_server_initialize(&prcv->pcns->target);
				qsc_socket_server_initialize(&srvs);

				serr = qsc_socket_server_listen_ipv6(&srvs, &prcv->pcns->target, &addt, QSMS_SERVER_PORT);

				if (serr == qsc_socket_exception_success)
				{
					qerr = listener_simplex_start(kset, prcv, send_func);
				}
				else
				{
					qsms_log_message(qsms_messages_connection_fail);
					qerr = qsms_error_connection_failure;
				}

				(void)qsc_socket_close_socket(&srvs);
			}
			else
			{
				qsms_log_message(qsms_messages_allocate_fail);
				qerr = qsms_error_memory_allocation;
			}
		}
		else
		{
			qsms_log_message(qsms_messages_allocate_fail);
			qerr = qsms_error_memory_allocation;
		}
	}
	else
	{
		qsms_log_message(qsms_messages_invalid_request);
		qerr = qsms_error_invalid_input;
	}

	if (prcv != NULL)
	{
		if (prcv->pcns != NULL)
		{
			qsms_connection_close(prcv->pcns, qsms_error_none, false);
			qsms_connection_state_dispose(prcv->pcns);
			qsc_memutils_secure_erase(prcv->pcns, sizeof(qsms_connection_state));
			qsc_memutils_alloc_free(prcv->pcns);
			prcv->pcns = NULL;
		}

		prcv->callback = NULL;
		qsc_memutils_alloc_free(prcv);
		prcv = NULL;
	}

	return qerr;
}

#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
/*! \brief Candidate authenticated barrier operation codes. */
typedef enum qsms_sync_operation
{
	qsms_sync_intent = 1U, /*!< Responder asks coordinator to rekey. */
	qsms_sync_prepare = 2U, /*!< Coordinator closes old application send admission. */
	qsms_sync_drained = 3U, /*!< Responder has closed old application send admission. */
	qsms_sync_confirm = 4U, /*!< Coordinator proves possession of new keys. */
	qsms_sync_confirmed = 5U /*!< Responder proves possession of new keys. */
} qsms_sync_operation;


/*! \brief Send the existing authenticated symmetric ratchet token at the authorized drain boundary.
* \param cns: Exclusive established connection, with old epoch cipher state.
* \param started: Monotonic ratchet transaction start; used for a whole-send deadline.
* \return True only when the complete request was sent and the local keys were advanced.
* \warning Partial sends are terminal; caller must abort on false. The public legacy sender is disabled.
*/
static bool qsms_sync_send_symmetric_ratchet_request(qsms_connection_state* cns, uint64_t started)
{
	qsms_network_packet pkt = { 0U };
	uint8_t token[QSMS_RTOK_SIZE] = { 0U };
	uint8_t frame[QSMS_HEADER_SIZE + QSMS_RTOK_SIZE + QSMS_SIMPLEX_MACTAG_SIZE] = { 0U };
	bool res;

	res = false;

	if (cns != NULL && cns->exflag == qsms_flag_session_established && cns->txseq != UINT64_MAX &&
		qsc_acp_generate(token, sizeof(token)) == true)
	{
		pkt.pmessage = frame + QSMS_HEADER_SIZE;
		qsms_header_create(&pkt, qsms_flag_symmetric_ratchet_request, cns->txseq + 1U, QSMS_RTOK_SIZE + QSMS_SIMPLEX_MACTAG_SIZE);
		qsms_packet_header_serialize(&pkt, frame);
		qsc_rcs_set_associated(&cns->txcpr, frame, QSMS_HEADER_SIZE);

		if (qsc_rcs_transform(&cns->txcpr, pkt.pmessage, token, sizeof(token)) == true)
		{
			cns->txseq += 1U;
			if (qsms_sync_send_all(&cns->target, frame, sizeof(frame), qsc_socket_send_flag_none, started) == sizeof(frame))
			{
				symmetric_ratchet(cns, token, sizeof(token));
				res = true;
			}
		}
	}

	qsc_memutils_secure_erase(token, sizeof(token));
	qsc_memutils_secure_erase(frame, sizeof(frame));
	return res;
}


/*! \brief Validate the Simplex ratchet kind for this synchronized revision.
* \param kind: Requested kind.
* \return True only for the mandatory symmetric ratchet.
*/
static bool qsms_sync_kind_supported(qsms_sync_kind kind)
{
	return kind == qsms_sync_kind_symmetric;
}

/*! \brief Test whether an owner can admit a new application send.
* \param state: Initialized exclusive state.
* \return True before the local traffic barrier.
*/
static bool qsms_sync_send_open(const qsms_sync_state* state)
{
	return state->phase == qsms_sync_idle || state->phase == qsms_sync_wait_prepare;
}

/*! \brief Reset the active transition after authenticated confirmation.
* \param state: Initialized exclusive state, with a valid pending epoch.
*/
static void qsms_sync_complete(qsms_sync_state* state)
{
	state->epoch += 1U;
	state->started = 0U;
	state->kind = qsms_sync_kind_none;
	state->phase = qsms_sync_idle;
	state->intent_seen = false;

	if (state->disposition == qsms_sync_pending)
	{
		state->disposition = qsms_sync_completed;
	}
}

/*! \brief Abort session, erase cipher and pending key state and shut down the socket.
* \param state: Initialized exclusive state; repeat safe. Owner closes socket and disposes native object later.
*/
void qsms_sync_abort(qsms_sync_state* state)
{
	if (state != NULL && state->connection != NULL && state->phase != qsms_sync_terminal)
	{
		qsms_connection_state* cns = state->connection;

		state->phase = qsms_sync_terminal;
		state->kind = qsms_sync_kind_none;
		state->started = 0U;
		state->intent_seen = false;

		if (state->disposition == qsms_sync_pending)
		{
			state->disposition = qsms_sync_request_failed;
		}

		cns->exflag = qsms_flag_none;
		(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
		qsc_rcs_dispose(&cns->rxcpr);
		qsc_rcs_dispose(&cns->txcpr);
		qsc_memutils_secure_erase(cns->rtcs, sizeof(cns->rtcs));
	}
}

/*! \brief Check active transaction deadline; abort on expiry or invalidated session.
* \param state: Initialized exclusive state.
* \return True if usable; false if terminal or invalid. Owner must poll even without traffic.
*/
bool qsms_sync_poll(qsms_sync_state* state)
{
	bool res;

	res = state != NULL && state->connection != NULL && state->phase != qsms_sync_terminal;

	if (res == true && (state->connection->exflag != qsms_flag_session_established ||
		(state->phase != qsms_sync_idle && (state->started == 0U || qsc_timerex_stopwatch_elapsed(state->started) >= QSMS_SYNC_TIMEOUT))))
	{
		qsms_sync_abort(state);
		res = false;
	}

	return res;
}

/*! \brief Initialize fresh barrier state for an distinct revision connection.
* \param state: Writable, previously unused state.
* \param connection: Borrowed established session, exclusively owned for its remaining lifetime.
* \return True on success; false on invalid connection. No socket ownership transfer.
* \warning Requires a successful native handshake using the distinct revision profile; does not perform a handshake itself. Not a stable public ABI.
*/
bool qsms_sync_initialize(qsms_sync_state* state, qsms_connection_state* connection)
{
	const char expected[QSMS_CONFIG_SIZE] = QSMS_SYNC_PROFILE;
	bool res;

	res = qsc_intutils_verify((const uint8_t*)QSMS_CONFIG_STRING, (const uint8_t*)expected, sizeof(expected)) == 0 && state != NULL && connection != NULL && connection->exflag == qsms_flag_session_established;

	if (res == true)
	{
		qsc_memutils_clear(state, sizeof(*state));
		state->connection = connection;
	}

	return res;
}

/*! \brief Seal and completely send a fixed-size authenticated barrier control.
* \param state: Exclusive session with selected kind and active epoch.
* \param operation: Candidate barrier operation.
* \return True only after full socket send; false requires terminal abort.
*/
static bool qsms_sync_write_control(qsms_sync_state* state, qsms_sync_operation operation)
{
	qsms_network_packet pkt = { 0U };
	uint8_t plain[QSMS_SYNC_CONTROL_SIZE] = { 0U };
	uint8_t frame[QSMS_HEADER_SIZE + QSMS_SYNC_CONTROL_SIZE + QSMS_SIMPLEX_MACTAG_SIZE] = { 0U };
	qsms_connection_state* cns = state->connection;
	bool res;

	res = state->epoch != UINT64_MAX && cns->txseq != UINT64_MAX && qsms_sync_poll(state);

	if (res == true)
	{
		plain[0U] = QSMS_SYNC_REVISION;
		plain[1U] = (uint8_t)operation;
		plain[2U] = (uint8_t)state->kind;
		qsc_intutils_be64to8(plain + 4U, state->epoch + 1U);
		pkt.pmessage = frame + QSMS_HEADER_SIZE;
		qsms_header_create(&pkt, (qsms_flags)QSMS_SYNC_FLAG, cns->txseq + 1U, QSMS_SYNC_CONTROL_SIZE + QSMS_SIMPLEX_MACTAG_SIZE);
		qsms_packet_header_serialize(&pkt, frame);
		qsc_rcs_set_associated(&cns->txcpr, frame, QSMS_HEADER_SIZE);
		res = qsc_rcs_transform(&cns->txcpr, pkt.pmessage, plain, sizeof(plain));

		if (res == true)
		{
			cns->txseq += 1U;
			res = qsms_sync_send_all(&cns->target, frame, sizeof(frame), qsc_socket_send_flag_none, state->started) == sizeof(frame);
		}
	}

	qsc_memutils_secure_erase(plain, sizeof(plain));
	qsc_memutils_secure_erase(frame, sizeof(frame));
	return res && qsms_sync_poll(state);
}

/*! \brief Send the selected existing symmetric exchange after the authenticated two-sided drain.
* \param state: Exclusive coordinator with selected kind and active deadline.
* \return True on complete token request and new-key confirmation send.
*/
static bool qsms_sync_exchange(qsms_sync_state* state)
{
	bool res;

	res = state->connection->txseq != UINT64_MAX && state->kind == qsms_sync_kind_symmetric;

	if (res == true)
	{
		res = qsms_sync_send_symmetric_ratchet_request(state->connection, state->started);
		state->phase = qsms_sync_wait_confirmed;

		if (res == true)
		{
			res = qsms_sync_write_control(state, qsms_sync_confirm);
		}
	}

	return res && qsms_sync_poll(state);
}

/*! \brief Admit a local ratchet request, without reporting completion.
* \param state: Initialized exclusive state.
* \param kind: Requested supported construction.
* \return Control on admission, busy/invalid before mutation, failed on terminal error.
*/
qsms_sync_result qsms_sync_request(qsms_sync_state* state, qsms_sync_kind kind)
{
	if (state == NULL || state->connection == NULL || qsms_sync_kind_supported(kind) == false)
	{
		return qsms_sync_invalid;
	}

	if (qsms_sync_poll(state) == false)
	{
		return qsms_sync_failed;
	}

	if (state->phase != qsms_sync_idle)
	{
		return qsms_sync_busy;
	}

	if (state->epoch == UINT64_MAX)
	{
		qsms_sync_abort(state);
		return qsms_sync_failed;
	}

	state->kind = kind;
	state->started = qsc_timerex_stopwatch_start();
	state->disposition = qsms_sync_pending;
	state->phase = state->connection->receiver ? qsms_sync_wait_prepare : qsms_sync_wait_drained;

	if (qsms_sync_write_control(state, state->connection->receiver ? qsms_sync_intent : qsms_sync_prepare) == false)
	{
		qsms_sync_abort(state);
		return qsms_sync_failed;
	}

	return qsms_sync_control;
}

/*! \brief Send application data only when permitted by the traffic barrier.
* \param state: Initialized exclusive state.
* \param message: Readable non-overlapping plaintext of length bytes.
* \param length: Nonzero plaintext length within the profile limit.
* \param frame: Writable scratch buffer, separate from message, at least header+length+tag bytes.
* \param capacity: Actual frame extent in bytes.
* \return Message on full send; busy/invalid before mutation; failed on terminal error.
* \warning Uses existing blocking transport; owner must not call legacy send or receive functions concurrently.
*/
qsms_sync_result qsms_sync_send(qsms_sync_state* state, const uint8_t* message, size_t length, uint8_t* frame, size_t capacity)
{
	qsms_network_packet pkt = { 0U };
	size_t extent;

	if (state == NULL || state->connection == NULL || message == NULL || frame == NULL || length == 0U ||
		length > QSMS_MESSAGE_MAX - QSMS_SIMPLEX_MACTAG_SIZE || capacity < QSMS_HEADER_SIZE + QSMS_SIMPLEX_MACTAG_SIZE + length)
	{
		return qsms_sync_invalid;
	}

	if (qsms_sync_poll(state) == false)
	{
		return qsms_sync_failed;
	}

	if (qsms_sync_send_open(state) == false)
	{
		return qsms_sync_busy;
	}

	pkt.pmessage = frame + QSMS_HEADER_SIZE;
	extent = QSMS_HEADER_SIZE + QSMS_SIMPLEX_MACTAG_SIZE + length;

	if (qsms_packet_encrypt(state->connection, &pkt, message, length) == qsms_error_none)
	{
		qsms_packet_header_serialize(&pkt, frame);

		if (qsms_sync_send_all(&state->connection->target, frame, extent, qsc_socket_send_flag_none, state->started) == extent && qsms_sync_poll(state))
		{
			qsc_memutils_secure_erase(frame, extent);
			return qsms_sync_message;
		}
	}

	qsc_memutils_secure_erase(frame, extent);
	qsms_sync_abort(state);
	return qsms_sync_failed;
}

/*! \brief Apply an authenticated control after exact encoding and epoch checks.
* \param state: Exclusive session.
* \param operation: Authenticated operation byte.
* \param kind: Authenticated selected or requested kind.
* \return True on expected role/phase transition; false requires terminal abort.
*/
static bool qsms_sync_transition(qsms_sync_state* state, uint8_t operation, qsms_sync_kind kind)
{
	bool res;

	res = false;

	if (state->connection->receiver == false)
	{
		if (operation == qsms_sync_intent && state->phase == qsms_sync_idle)
		{
			state->started = qsc_timerex_stopwatch_start();
			state->kind = kind;
			state->intent_seen = true;
			state->phase = qsms_sync_wait_drained;
			res = qsms_sync_write_control(state, qsms_sync_prepare);
		}
		else if (operation == qsms_sync_intent && state->phase == qsms_sync_wait_drained && state->intent_seen == false)
		{
			/* PREPARE already chose the kind; the responder resolves its local disposition on receipt. */
			state->intent_seen = true;
			res = true;
		}
		else if (operation == qsms_sync_drained && state->phase == qsms_sync_wait_drained && state->kind == kind)
		{
			res = qsms_sync_exchange(state);
		}
		else if (operation == qsms_sync_confirmed && state->phase == qsms_sync_wait_confirmed && state->kind == kind)
		{
			qsms_sync_complete(state);
			res = true;
		}
	}
	else
	{
		if (operation == qsms_sync_prepare && (state->phase == qsms_sync_idle || state->phase == qsms_sync_wait_prepare))
		{
			if (state->phase == qsms_sync_idle)
			{
				state->started = qsc_timerex_stopwatch_start();
			}
			else if (state->kind != kind)
			{
				state->disposition = qsms_sync_superseded;
			}

			state->kind = kind;
			state->phase = qsms_sync_wait_exchange;
			res = qsms_sync_write_control(state, qsms_sync_drained);
		}
		else if (operation == qsms_sync_confirm && state->phase == qsms_sync_wait_confirm && state->kind == kind)
		{
			res = qsms_sync_write_control(state, qsms_sync_confirmed);

			if (res == true)
			{
				qsms_sync_complete(state);
			}
		}
	}

	return res;
}

/*! \brief Authenticate, decode and process a candidate barrier control record.
* \param state: Exclusive session.
* \param packet: Complete validated outer frame with exact accessible extent.
* \return True on authenticated valid transition; false requires terminal abort.
*/
static bool qsms_sync_read_control(qsms_sync_state* state, const qsms_network_packet* packet)
{
	uint8_t header[QSMS_HEADER_SIZE] = { 0U };
	uint8_t plain[QSMS_SYNC_CONTROL_SIZE] = { 0U };
	qsms_connection_state* cns = state->connection;
	bool res;

	res = false;

	if (packet->msglen == QSMS_SYNC_CONTROL_SIZE + QSMS_SIMPLEX_MACTAG_SIZE && state->epoch != UINT64_MAX)
	{
		qsms_packet_header_serialize(packet, header);
		qsc_rcs_set_associated(&cns->rxcpr, header, sizeof(header));

		if (qsc_rcs_transform(&cns->rxcpr, plain, packet->pmessage, sizeof(plain)) == true)
		{
			cns->rxseq += 1U;

			if (plain[0U] == QSMS_SYNC_REVISION && plain[3U] == 0U && qsc_intutils_be8to64(plain + 4U) == state->epoch + 1U &&
				qsms_sync_kind_supported((qsms_sync_kind)plain[2U]) && qsms_sync_poll(state))
			{
				res = qsms_sync_transition(state, plain[1U], (qsms_sync_kind)plain[2U]);
			}
		}
	}

	qsc_memutils_secure_erase(plain, sizeof(plain));
	return res;
}

/*! \brief Process one complete received frame in TCP order.
* \param state: Initialized exclusive state.
* \param packet: Borrowed decoded header and accessible payload; no concurrent access.
* \param payload_length: Exact accessible payload extent.
* \param output: Writable non-overlapping plaintext buffer; required for application frames only.
* \param capacity: Actual output extent in bytes.
* \param written: Writable plaintext length, zero on non-message results.
* \return Message for authenticated application data; control for processed control; invalid on insufficient local output before mutation (same frame may be retried); failed on protocol/crypto error.
*/
qsms_sync_result qsms_sync_process(qsms_sync_state* state, const qsms_network_packet* packet, size_t payload_length, uint8_t* output, size_t capacity, size_t* written)
{
	qsms_connection_state* cns;
	bool res;

	if (written == NULL)
	{
		return qsms_sync_invalid;
	}

	*written = 0U;

	if (state == NULL || state->connection == NULL || packet == NULL)
	{
		return qsms_sync_invalid;
	}

	if (qsms_sync_poll(state) == false)
	{
		return qsms_sync_failed;
	}

	cns = state->connection;
	res = false;

	if (packet->pmessage != NULL && packet->msglen == payload_length && payload_length <= QSMS_MESSAGE_MAX &&
		cns->rxseq != UINT64_MAX && packet->sequence == cns->rxseq + 1U && qsms_packet_time_valid(packet))
	{
		if (packet->flag == qsms_flag_encrypted_message && (qsms_sync_send_open(state) || state->phase == qsms_sync_wait_drained) && payload_length > QSMS_SIMPLEX_MACTAG_SIZE)
		{
			if (output == NULL || capacity < payload_length - QSMS_SIMPLEX_MACTAG_SIZE)
			{
				return qsms_sync_invalid;
			}

			if (qsms_packet_decrypt(cns, output, written, packet) == qsms_error_none && qsms_sync_poll(state))
			{
				return qsms_sync_message;
			}

			qsc_memutils_secure_erase(output, payload_length - QSMS_SIMPLEX_MACTAG_SIZE);
			*written = 0U;
		}
		else if ((uint8_t)packet->flag == QSMS_SYNC_FLAG)
		{
			res = qsms_sync_read_control(state, packet);
		}
		else if (state->phase == qsms_sync_wait_exchange && state->kind == qsms_sync_kind_symmetric && packet->flag == qsms_flag_symmetric_ratchet_request)
		{
			res = symmetric_ratchet_response(cns, packet);

			if (res == true)
			{
				state->phase = qsms_sync_wait_confirm;
			}
		}
	}

	if (res == true && qsms_sync_poll(state))
	{
		return qsms_sync_control;
	}

	qsms_sync_abort(state);
	return qsms_sync_failed;
}

/*! \brief Run the exclusive synchronized owner on an already authenticated connection.
* \param connection: Borrowed established connection, exclusively owned until return. Socket is shut down but not closed.
* \param callback: Owner callback; false requests termination. No raw socket or cipher operations permitted.
* \param context: Borrowed application context, valid until return.
* \param interval: Automatic rekey interval in milliseconds; zero disables scheduling.
* \param kind: Scheduled ratchet construction, or none when interval is zero.
* \return No error on requested stop; otherwise native status. After admission, session cipher state is invalidated on return; invalid arguments leave the connection unchanged.
*/
qsms_errors qsms_sync_run(qsms_connection_state* connection, qsms_sync_owner_callback callback, void* context, uint64_t interval, qsms_sync_kind kind)
{
	qsms_sync_state state = { 0U };
	qsms_network_packet pkt = { 0U };
	struct timeval wait = { 0, 10000L };
	uint8_t* frame;
	uint8_t* plain;
	uint64_t frame_start;
	uint64_t scheduled;
	uint64_t epoch;
	size_t position;
	size_t extent;
	size_t count;
	size_t written;
	qsms_sync_result result;
	qsms_errors error;
	qsc_socket_exceptions status;

	if (callback == NULL || (interval != 0U && qsms_sync_kind_supported(kind) == false) || qsms_sync_initialize(&state, connection) == false)
	{
		return qsms_error_invalid_input;
	}

	frame = (uint8_t*)qsc_memutils_malloc(QSMS_HEADER_SIZE + QSMS_MESSAGE_MAX);
	plain = (uint8_t*)qsc_memutils_malloc(QSMS_MESSAGE_MAX);
	error = qsms_error_memory_allocation;

	if (frame != NULL && plain != NULL)
	{
		error = qsms_error_connection_failure;

		if (qsc_socket_set_blocking(&connection->target, false) == qsc_socket_exception_success)
		{
			position = 0U;
			extent = QSMS_HEADER_SIZE;
			frame_start = 0U;
			scheduled = qsc_timerex_stopwatch_start();
			epoch = 0U;
			error = qsms_error_none;

			while (qsms_sync_poll(&state) == true)
			{
				if (position != 0U && qsc_timerex_stopwatch_elapsed(frame_start) >= QSMS_FRAME_TIMEOUT)
				{
					error = qsms_error_receive_failure;
					break;
				}

				if (epoch != state.epoch)
				{
					epoch = state.epoch;
					scheduled = qsc_timerex_stopwatch_start();
				}

				if (interval != 0U && scheduled == 0U)
				{
					error = qsms_error_keychain_fail;
					break;
				}

				if (interval != 0U && state.phase == qsms_sync_idle && qsc_timerex_stopwatch_elapsed(scheduled) >= interval)
				{
					if (qsms_sync_request(&state, kind) != qsms_sync_control)
					{
						error = qsms_error_keychain_fail;
						break;
					}
				}

				count = 0U;
				status = qsc_socket_receive_progress(&connection->target, frame + position, extent - position, qsc_socket_receive_flag_none, &count);

				if (count != 0U && position == 0U)
				{
					frame_start = qsc_timerex_stopwatch_start();
				}

				position += count;

				if (status != qsc_socket_exception_success && status != qsc_socket_exception_would_block)
				{
					error = qsms_error_receive_failure;
					break;
				}

				if (position == QSMS_HEADER_SIZE && extent == QSMS_HEADER_SIZE)
				{
					qsms_packet_header_deserialize(frame, &pkt);

					if (pkt.msglen == 0U || pkt.msglen > QSMS_MESSAGE_MAX)
					{
						error = qsms_error_invalid_request;
						break;
					}

					extent = QSMS_HEADER_SIZE + pkt.msglen;
				}

				if (position != 0U && (frame_start == 0U || qsc_timerex_stopwatch_elapsed(frame_start) >= QSMS_FRAME_TIMEOUT))
				{
					error = qsms_error_receive_failure;
					break;
				}

				if (position == extent)
				{
					pkt.pmessage = frame + QSMS_HEADER_SIZE;
					result = qsms_sync_process(&state, &pkt, pkt.msglen, plain, QSMS_MESSAGE_MAX, &written);
					position = 0U;
					extent = QSMS_HEADER_SIZE;
					frame_start = 0U;

					if (result != qsms_sync_message && result != qsms_sync_control)
					{
						error = qsms_error_receive_failure;
						break;
					}

					if (result == qsms_sync_message)
					{
						if (callback(&state, context, plain, written) == false)
						{
							break;
						}

						qsc_memutils_secure_erase(plain, written);
					}
				}

				if (callback(&state, context, NULL, 0U) == false)
				{
					break;
				}

				if (count == 0U)
				{
					(void)qsc_socket_receive_ready(&connection->target, &wait);
				}
			}

			if (state.phase == qsms_sync_terminal)
			{
				error = qsms_error_keychain_fail;
			}
		}
	}

	qsms_sync_abort(&state);

	if (frame != NULL)
	{
		qsc_memutils_secure_erase(frame, QSMS_HEADER_SIZE + QSMS_MESSAGE_MAX);
		qsc_memutils_alloc_free(frame);
	}

	if (plain != NULL)
	{
		qsc_memutils_secure_erase(plain, QSMS_MESSAGE_MAX);
		qsc_memutils_alloc_free(plain);
	}

	return error;
}


/*! \brief Authenticate a borrowed connected socket as Simplex initiator and run synchronized owner.
* \param socket: Borrowed connected blocking TCP socket; caller retains descriptor ownership.
* \param peer: Borrowed pinned verification key, matching this wire profile and valid expiry.
* \param callback: Exclusive session-owner callback, not retained after return.
* \param context: Borrowed caller-owned context.
* \param interval: Automatic symmetric rekey interval in milliseconds; zero disables.
* \param kind: Symmetric when enabled, otherwise none or symmetric.
* \return Native status; on an admitted operation the borrowed socket is shut down on return.
*/
qsms_errors qsms_sync_initiate(qsc_socket* socket, const qsms_client_verification_key* peer, qsms_sync_owner_callback callback, void* context, uint64_t interval, qsms_sync_kind kind)
{
	qsms_connection_state* connection;
	qsms_kex_simplex_client_state* kex;
	qsms_errors error;
	uint64_t now;

	if (socket == NULL || peer == NULL || callback == NULL ||
		(interval != 0U && qsms_sync_kind_supported(kind) == false) ||
		socket->connection_status != qsc_socket_state_connected || socket->connection == QSC_UNINITIALIZED_SOCKET)
	{
		return qsms_error_invalid_input;
	}

	if (qsc_intutils_verify(peer->config, (const uint8_t*)QSMS_CONFIG_STRING, QSMS_CONFIG_SIZE) != 0)
	{
		return qsms_error_unknown_protocol;
	}

	now = qsc_timestamp_datetime_utc();

	if (now == 0U || peer->expiration == 0U || peer->expiration < now)
	{
		return qsms_error_key_expired;
	}

	connection = (qsms_connection_state*)qsc_memutils_calloc(1U, sizeof(qsms_connection_state));
	kex = (qsms_kex_simplex_client_state*)qsc_memutils_calloc(1U, sizeof(qsms_kex_simplex_client_state));
	error = qsms_error_memory_allocation;

	if (connection != NULL && kex != NULL)
	{
		connection->target = *socket;
		client_simplex_state_initialize(kex, connection, peer);
		error = qsms_kex_simplex_client_key_exchange(kex, connection);
		qsc_memutils_secure_erase(kex, sizeof(*kex));

		if (error == qsms_error_none)
		{
			error = qsms_sync_run(connection, callback, context, interval, kind);
		}

		qsms_connection_state_dispose(connection);
	}

	(void)qsc_socket_shut_down(socket, qsc_socket_shut_down_flag_both);

	if (connection != NULL)
	{
		qsc_memutils_secure_erase(connection, sizeof(*connection));
		qsc_memutils_alloc_free(connection);
	}

	if (kex != NULL)
	{
		qsc_memutils_secure_erase(kex, sizeof(*kex));
		qsc_memutils_alloc_free(kex);
	}

	return error;
}

/*! \brief Authenticate a borrowed connected socket as Simplex responder and run synchronized owner.
* \param socket: Borrowed connected blocking TCP socket; caller retains descriptor ownership.
* \param identity: Borrowed signing credential, matching the exact profile and valid expiry.
* \param callback: Exclusive session-owner callback, not retained after return.
* \param context: Borrowed caller-owned context.
* \param interval: Automatic symmetric ratchet interval in milliseconds; zero disables.
* \param kind: Symmetric when enabled, otherwise none or symmetric.
* \return Native status; on an admitted operation the borrowed socket is shut down on return.
*/
qsms_errors qsms_sync_respond(qsc_socket* socket, const qsms_server_signature_key* identity, qsms_sync_owner_callback callback, void* context, uint64_t interval, qsms_sync_kind kind)
{
	qsms_connection_state* connection;
	qsms_kex_simplex_server_state* kex;
	listener_receiver_state receiver = { 0U };
	qsms_errors error;
	uint64_t now;

	if (socket == NULL || identity == NULL || callback == NULL ||
		(interval != 0U && qsms_sync_kind_supported(kind) == false) ||
		socket->connection_status != qsc_socket_state_connected || socket->connection == QSC_UNINITIALIZED_SOCKET)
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

	connection = (qsms_connection_state*)qsc_memutils_calloc(1U, sizeof(qsms_connection_state));
	kex = (qsms_kex_simplex_server_state*)qsc_memutils_calloc(1U, sizeof(qsms_kex_simplex_server_state));
	error = qsms_error_memory_allocation;

	if (connection != NULL && kex != NULL)
	{
		connection->target = *socket;
		receiver.pcns = connection;
		listener_simplex_state_initialize(kex, &receiver, identity);
		error = qsms_kex_simplex_server_key_exchange(kex, connection);
		qsc_memutils_secure_erase(kex, sizeof(*kex));

		if (error == qsms_error_none)
		{
			error = qsms_sync_run(connection, callback, context, interval, kind);
		}

		qsms_connection_state_dispose(connection);
	}

	(void)qsc_socket_shut_down(socket, qsc_socket_shut_down_flag_both);

	if (connection != NULL)
	{
		qsc_memutils_secure_erase(connection, sizeof(*connection));
		qsc_memutils_alloc_free(connection);
	}

	if (kex != NULL)
	{
		qsc_memutils_secure_erase(kex, sizeof(*kex));
		qsc_memutils_alloc_free(kex);
	}

	return error;
}
#endif /* QSMS_RATCHET_SYNC_INTEGRATION */
