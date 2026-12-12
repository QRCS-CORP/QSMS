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
#include "connections.h"
#include "server.h"
#include "intutils.h"
#include "timerex.h"
#include "ratchet_sync.h"
#include "rcs.h"
#include "memutils.h"
#include "socketserver.h"
#include "timestamp.h"
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

/*! \brief Test-only synchronized owner session with socketpair transport. */
typedef struct qsms_sync_test_peer
{
	qsms_connection_state state; /*!< Session exclusively owned by worker. */
	uint8_t txnonce[QSMS_NONCE_SIZE]; /*!< Unique local send nonce. */
	uint8_t rxnonce[QSMS_NONCE_SIZE]; /*!< Unique local receive nonce. */
	unsigned messages; /*!< Authenticated messages received. */
	unsigned sent; /*!< Application frames fully sent. */
	unsigned confirmed; /*!< Highest confirmed ratchet epoch reached. */
	bool requested; /*!< Local request admitted. */
	bool bad; /*!< Failure marker. */
	bool automatic; /*!< When true use scheduled rekeys. */
	qsms_errors result; /*!< Owner outcome. */
	const atomic_uint* server_ready_count; /*!< Optional concurrent-server stop barrier. */
} qsms_sync_test_peer;

/*! \brief Authenticated short binary application exchange and manual rekey request.
* \param sync: Exclusive state borrowed until callback returns.
* \param context: Mutable test peer context owned by the worker.
* \param message: Borrowed data, or NULL on tick.
* \param length: Exact inbound bytes; zero on tick.
* \return True to continue; false to terminate after all checks complete.
*/
static bool qsms_sync_test_callback(qsms_sync_state* sync, void* context, const uint8_t* message, size_t length)
{
	qsms_sync_test_peer* peer = (qsms_sync_test_peer*)context;
	uint8_t data[4U] = { 0xA7U, 0x00U, 0x5CU, 0xE1U };
	uint8_t frame[QSMS_HEADER_SIZE + QSMS_SIMPLEX_MACTAG_SIZE + 4U] = { 0U };
	qsms_sync_result res;

	if (message != NULL)
	{
		if (length != sizeof(data) || qsc_memutils_are_equal(data, message, length) == false)
		{
			peer->bad = true;
			return false;
		}
		peer->messages += 1U;
	}

	if (peer->automatic == false && peer->requested == false && sync->epoch == 0U)
	{
		res = qsms_sync_request(sync, qsms_sync_kind_symmetric);
		if (res == qsms_sync_control)
		{
			peer->requested = true;
		}
		else if (res != qsms_sync_busy)
		{
			peer->bad = true;
			return false;
		}
	}

	if (sync->epoch > peer->confirmed)
	{
		peer->confirmed = (unsigned)sync->epoch;
	}

	if (peer->sent <= sync->epoch && peer->sent < 2U)
	{
		res = qsms_sync_send(sync, data, sizeof(data), frame, sizeof(frame));
		if (res == qsms_sync_message)
		{
			peer->sent += 1U;
		}
		else if (res != qsms_sync_busy)
		{
			peer->bad = true;
			return false;
		}
	}

	if (sync->epoch >= (peer->automatic ? 2U : 1U) && peer->messages >= (peer->automatic ? 2U : 1U))
	{
		if (peer->server_ready_count != NULL && atomic_load(peer->server_ready_count) < 2U)
		{
			return true;
		}
		return false;
	}

	return true;
}

/*! \brief Run one exclusive connection owner in a worker.
* \param context: Writable worker-local peer test record.
* \return NULL after synchronized owner has returned.
*/
static void* qsms_sync_test_worker(void* context)
{
	qsms_sync_test_peer* peer = (qsms_sync_test_peer*)context;
	peer->result = qsms_sync_run(&peer->state, qsms_sync_test_callback, peer,
		peer->automatic ? 300U : 0U, qsms_sync_kind_symmetric);
	return NULL;
}

/*! \brief Create complementary directional AEAD states for a test pair.
* \param a: Writable coordinator state and nonce buffers.
* \param b: Writable responder state and nonce buffers.
* \return True if two native connected sockets and four session directions initialized.
*/
static bool qsms_sync_test_pair_initialize(qsms_sync_test_peer* a, qsms_sync_test_peer* b)
{
	uint8_t keya[QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE] = { 0U };
	uint8_t keyb[QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE] = { 0U };
	qsc_rcs_keyparams kp = { 0U };
	int sockets[2] = { -1, -1 };

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
	{
		return false;
	}

	qsc_memutils_clear(a, sizeof(*a));
	qsc_memutils_clear(b, sizeof(*b));
	qsc_socket_server_initialize(&a->state.target);
	qsc_socket_server_initialize(&b->state.target);
	a->state.target.connection = sockets[0];
	b->state.target.connection = sockets[1];
	a->state.target.connection_status = qsc_socket_state_connected;
	b->state.target.connection_status = qsc_socket_state_connected;
	a->state.target.socket_transport = qsc_socket_transport_stream;
	b->state.target.socket_transport = qsc_socket_transport_stream;
	a->state.exflag = qsms_flag_session_established;
	b->state.exflag = qsms_flag_session_established;
	a->state.receiver = false;
	b->state.receiver = true;

	for (size_t i = 0U; i < sizeof(keya); ++i)
	{
		keya[i] = (uint8_t)(i + 1U);
		keyb[i] = (uint8_t)(i + 51U);
		a->state.rtcs[i] = (uint8_t)(i + 100U);
		b->state.rtcs[i] = (uint8_t)(i + 100U);
	}
	for (size_t i = 0U; i < QSMS_NONCE_SIZE; ++i)
	{
		a->txnonce[i] = (uint8_t)(i + 4U);
		b->rxnonce[i] = (uint8_t)(i + 4U);
		b->txnonce[i] = (uint8_t)(i + 90U);
		a->rxnonce[i] = (uint8_t)(i + 90U);
	}

	kp.keylen = QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE;
	kp.key = keya;
	kp.nonce = a->txnonce;
	qsc_rcs_initialize(&a->state.txcpr, &kp, true);
	kp.nonce = b->rxnonce;
	qsc_rcs_initialize(&b->state.rxcpr, &kp, false);
	kp.key = keyb;
	kp.nonce = b->txnonce;
	qsc_rcs_initialize(&b->state.txcpr, &kp, true);
	kp.nonce = a->rxnonce;
	qsc_rcs_initialize(&a->state.rxcpr, &kp, false);
	qsc_memutils_secure_erase(keya, sizeof(keya));
	qsc_memutils_secure_erase(keyb, sizeof(keyb));
	return true;
}

/*! \brief Exercise crossed ratchet intent and bidirectional application data on live sockets.
* \return True when owner loops complete without an error and confirm a full epoch.
*/
static bool qsms_sync_test_crossed_manual(void)
{
	qsms_sync_test_peer a = { 0U };
	qsms_sync_test_peer b = { 0U };
	pthread_t first;
	pthread_t second;
	bool passed;

	if (qsms_sync_test_pair_initialize(&a, &b) == false)
	{
		fprintf(stderr, "MANUAL-01: socketpair failed\n");
		return false;
	}
	a.automatic = false;
	b.automatic = false;
	if (pthread_create(&first, NULL, qsms_sync_test_worker, &a) != 0)
	{
		return false;
	}
	if (pthread_create(&second, NULL, qsms_sync_test_worker, &b) != 0)
	{
		(void)pthread_join(first, NULL);
		return false;
	}
	(void)pthread_join(first, NULL);
	(void)pthread_join(second, NULL);
	passed = a.result == qsms_error_none && b.result == qsms_error_none &&
		a.bad == false && b.bad == false && a.confirmed >= 1U && b.confirmed >= 1U &&
		a.messages >= 1U && b.messages >= 1U;
	fprintf(stderr, "MANUAL diagnostics: a=%u/%u e=%u sent=%u bad=%d, b=%u/%u e=%u sent=%u bad=%d\n",
		(unsigned)a.result, a.messages, a.confirmed, a.sent, (int)a.bad,
		(unsigned)b.result, b.messages, b.confirmed, b.sent, (int)b.bad);
	return passed;
}

/*! \brief Exercise repeated automatic synchronized ratchets without external send/receive threads.
* \return True after two confirmed epochs and fresh bidirectional application records.
*/
static bool qsms_sync_test_automatic_rekey(void)
{
	qsms_sync_test_peer a = { 0U };
	qsms_sync_test_peer b = { 0U };
	pthread_t first;
	pthread_t second;
	bool passed;

	if (qsms_sync_test_pair_initialize(&a, &b) == false)
	{
		fprintf(stderr, "AUTO-01: connected socketpair unavailable\n");
		return false;
	}
	a.automatic = true;
	b.automatic = true;
	if (pthread_create(&first, NULL, qsms_sync_test_worker, &a) != 0)
	{
		return false;
	}
	if (pthread_create(&second, NULL, qsms_sync_test_worker, &b) != 0)
	{
		(void)pthread_join(first, NULL);
		return false;
	}
	(void)pthread_join(first, NULL);
	(void)pthread_join(second, NULL);
	passed = a.result == qsms_error_none && b.result == qsms_error_none &&
		a.bad == false && b.bad == false && a.confirmed >= 2U && b.confirmed >= 2U &&
		a.messages >= 2U && b.messages >= 2U;
	fprintf(stderr, "AUTO diagnostics: a=%u/%u e=%u sent=%u, b=%u/%u e=%u sent=%u\n",
		(unsigned)a.result, a.messages, a.confirmed, a.sent,
		(unsigned)b.result, b.messages, b.confirmed, b.sent);
	return passed;
}

/*! \brief Reject the old direct sender under the opt-in revision without state mutation.
* \return True when direct entry point refuses to send and preserves sequence.
*/
static bool qsms_sync_test_legacy_entry_rejected(void)
{
	qsms_connection_state cns = { 0U };
	cns.exflag = qsms_flag_session_established;
	cns.txseq = 22U;
	return qsms_simplex_send_symmetric_ratchet_request(&cns) == false && cns.txseq == 22U;
}

/*! \brief Reject an unauthenticated control and invalidate the session permanently.
* \return True when corrupted control fails closed rather than advancing epoch.
*/
static bool qsms_sync_test_corrupt_control(void)
{
	qsms_sync_test_peer a = { 0U };
	qsms_sync_test_peer b = { 0U };
	qsms_sync_state state = { 0U };
	qsms_network_packet pkt = { 0U };
	uint8_t tampered[QSMS_SYNC_CONTROL_SIZE + QSMS_SIMPLEX_MACTAG_SIZE] = { 0U };
	uint8_t buffer[1U] = { 0U };
	size_t written = 0U;
	qsms_sync_result result;
	bool passed;

	if (qsms_sync_test_pair_initialize(&a, &b) == false)
	{
		fprintf(stderr, "TAMPER-01: socketpair failed\n");
		return false;
	}
	if (qsms_sync_initialize(&state, &a.state) == false)
	{
		return false;
	}
	qsms_header_create(&pkt, (qsms_flags)QSMS_SYNC_FLAG, 1U, sizeof(tampered));
	pkt.pmessage = tampered;
	result = qsms_sync_process(&state, &pkt, sizeof(tampered), buffer, sizeof(buffer), &written);
	passed = result == qsms_sync_failed && state.phase == qsms_sync_terminal && written == 0U;
	(void)qsc_socket_close_socket(&a.state.target);
	(void)qsc_socket_close_socket(&b.state.target);
	return passed;
}


/*! \brief Test-only authenticated connected TCP endpoint. */
typedef struct qsms_sync_test_live_args
{
	qsms_sync_test_peer peer; /*!< Collected callback result. */
	qsc_socket socket; /*!< Borrowed connected native socket, closed by test after the worker. */
	const qsms_server_signature_key* identity; /*!< Borrowed server identity when responder. */
	const qsms_client_verification_key* verification; /*!< Borrowed pinned key when initiator. */
	bool responder; /*!< True for the authenticated server. */
} qsms_sync_test_live_args;

/*! \brief Run one live authenticated Simplex adapter worker.
* \param input: Mutable endpoint test arguments.
* \return NULL after adapter and callback owner return.
*/
static void* qsms_sync_test_live_worker(void* input)
{
	qsms_sync_test_live_args* args = (qsms_sync_test_live_args*)input;
	if (args->responder == true)
	{
		args->peer.result = qsms_sync_respond(&args->socket, args->identity,
			qsms_sync_test_callback, &args->peer, 0U, qsms_sync_kind_symmetric);
	}
	else
	{
		args->peer.result = qsms_sync_initiate(&args->socket, args->verification,
			qsms_sync_test_callback, &args->peer, 0U, qsms_sync_kind_symmetric);
	}
	return NULL;
}

/*! \brief Create two connected IPv4 or IPv6 TCP sockets using ephemeral loopback port.
* \param family: AF_INET or AF_INET6.
* \param initiator: Writable connected client QSC descriptor.
* \param responder: Writable accepted server QSC descriptor.
* \return True on two connected descriptors; false after closing partial native sockets.
*/
static bool qsms_sync_test_connect_tcp(int family, qsc_socket* initiator, qsc_socket* responder)
{
	struct sockaddr_storage address = { 0U };
	socklen_t length;
	int listen_fd;
	int client_fd;
	int server_fd;
	int reuse;
	int res;

	listen_fd = socket(family, SOCK_STREAM, 0);
	client_fd = -1;
	server_fd = -1;
	reuse = 1;
	res = -1;

	if (listen_fd >= 0)
	{
		(void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
		if (family == AF_INET)
		{
			struct sockaddr_in* a4 = (struct sockaddr_in*)&address;
			a4->sin_family = AF_INET;
			a4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
			a4->sin_port = htons(0U);
			length = sizeof(*a4);
		}
		else
		{
			struct sockaddr_in6* a6 = (struct sockaddr_in6*)&address;
			a6->sin6_family = AF_INET6;
			a6->sin6_addr = in6addr_loopback;
			a6->sin6_port = htons(0U);
			length = sizeof(*a6);
		}
		res = bind(listen_fd, (struct sockaddr*)&address, length);
		if (res == 0 && listen(listen_fd, 2) == 0 && getsockname(listen_fd, (struct sockaddr*)&address, &length) == 0)
		{
			client_fd = socket(family, SOCK_STREAM, 0);
			if (client_fd >= 0 && connect(client_fd, (struct sockaddr*)&address, length) == 0)
			{
				server_fd = accept(listen_fd, NULL, NULL);
			}
		}
		(void)close(listen_fd);
	}

	if (server_fd < 0)
	{
		if (client_fd >= 0)
		{
			(void)close(client_fd);
		}
		return false;
	}
	qsc_socket_server_initialize(initiator);
	qsc_socket_server_initialize(responder);
	initiator->connection = client_fd;
	responder->connection = server_fd;
	initiator->address_family = family == AF_INET ? qsc_socket_address_family_ipv4 : qsc_socket_address_family_ipv6;
	responder->address_family = initiator->address_family;
	initiator->connection_status = qsc_socket_state_connected;
	responder->connection_status = qsc_socket_state_connected;
	initiator->socket_transport = qsc_socket_transport_stream;
	responder->socket_transport = qsc_socket_transport_stream;
	initiator->socket_protocol = qsc_socket_protocol_tcp;
	responder->socket_protocol = qsc_socket_protocol_tcp;
	return true;
}

/*! \brief Exercise end-to-end authenticated TCP handshake, binary exchange, and confirmed ratchet.
* \param family: Address family to exercise, either IPv4 or IPv6.
* \return True when the initiator and responder both complete their native owners.
*/
static bool qsms_sync_test_tcp_handshake(int family)
{
	qsms_sync_test_live_args a = { 0U };
	qsms_sync_test_live_args b = { 0U };
	qsms_client_verification_key pub = { 0U };
	qsms_server_signature_key priv = { 0U };
	uint8_t keyid[QSMS_KEYID_SIZE] = { 0U };
	pthread_t first;
	pthread_t second;
	bool passed;

	for (size_t i = 0U; i < sizeof(keyid); ++i)
	{
		keyid[i] = (uint8_t)(0x30U + i);
	}
	qsms_generate_keypair(&pub, &priv, keyid);
	if (priv.expiration == 0U || qsms_sync_test_connect_tcp(family, &a.socket, &b.socket) == false)
	{
		fprintf(stderr, "TCP-01: key generation or connected loopback pair failed for family %d\n", family);
		return false;
	}
	b.responder = true;
	b.identity = &priv;
	a.verification = &pub;
	a.peer.automatic = false;
	b.peer.automatic = false;
	if (pthread_create(&first, NULL, qsms_sync_test_live_worker, &b) != 0)
	{
		return false;
	}
	if (pthread_create(&second, NULL, qsms_sync_test_live_worker, &a) != 0)
	{
		(void)pthread_join(first, NULL);
		return false;
	}
	(void)pthread_join(second, NULL);
	(void)pthread_join(first, NULL);
	passed = a.peer.result == qsms_error_none && b.peer.result == qsms_error_none &&
		a.peer.bad == false && b.peer.bad == false && a.peer.confirmed >= 1U && b.peer.confirmed >= 1U &&
		a.peer.messages >= 1U && b.peer.messages >= 1U;
	fprintf(stderr, "TCP family=%d: initiator=%u/%u epoch=%u responder=%u/%u epoch=%u\n", family,
		(unsigned)a.peer.result, a.peer.messages, a.peer.confirmed,
		(unsigned)b.peer.result, b.peer.messages, b.peer.confirmed);
	(void)qsc_socket_close_socket(&a.socket);
	(void)qsc_socket_close_socket(&b.socket);
	qsc_memutils_secure_erase(&priv, sizeof(priv));
	return passed;
}

/*! \brief End-to-end authenticated IPv4 handshake with synchronized ratchet.
* \return True when both endpoint owners report success.
*/
static bool qsms_sync_test_tcp_ipv4(void)
{
	return qsms_sync_test_tcp_handshake(AF_INET);
}

/*! \brief End-to-end authenticated IPv6 handshake with synchronized ratchet.
* \return True when both endpoint owners report success.
*/
static bool qsms_sync_test_tcp_ipv6(void)
{
	return qsms_sync_test_tcp_handshake(AF_INET6);
}


/*! \brief Single connected-session counters indexed by the pool's reserved connection ID. */
typedef struct qsms_sync_test_server_slot
{
	unsigned sent; /*!< Completed application sends on this session. */
	unsigned received; /*!< Authenticated application messages on this session. */
	unsigned epoch; /*!< Maximum peer-confirmed epoch observed by its worker. */
	bool requested; /*!< Whether an intent was admitted. */
	bool invalid; /*!< Invalid callback or record observed by its owner. */
	bool ready; /*!< This independently owned session reached confirmed epoch and inbound data. */
} qsms_sync_test_server_slot;

/*! \brief Shared server context whose distinct slots are owned by distinct connection workers. */
typedef struct qsms_sync_test_server_context
{
	qsms_sync_test_server_slot slots[QSMS_CONNECTIONS_MAX]; /*!< Indexed per-worker state, not concurrently shared. */
	atomic_uint ready_count; /*!< Number of concurrent active sessions reaching confirmed epoch. */
} qsms_sync_test_server_context;

/*! \brief Server callback executes for one pool connection with no concurrent access to its slot.
* \param state: Borrowed exclusive owner state of one accepted session.
* \param context: Shared application context containing distinct per-CID slots.
* \param message: Authenticated borrowed binary data or NULL on tick.
* \param length: Exact authenticated byte count.
* \return True to continue, false after one independently confirmed ratchet and exchange.
*/
static bool qsms_sync_test_server_callback(qsms_sync_state* state, void* context, const uint8_t* message, size_t length)
{
	qsms_sync_test_server_context* server = (qsms_sync_test_server_context*)context;
	qsms_sync_test_server_slot* slot;
	uint8_t data[4U] = { 0xA7U, 0x00U, 0x5CU, 0xE1U };
	uint8_t frame[QSMS_HEADER_SIZE + QSMS_SIMPLEX_MACTAG_SIZE + 4U] = { 0U };
	qsms_sync_result result;
	uint32_t cid;

	cid = state->connection->cid;
	if (cid >= QSMS_CONNECTIONS_MAX)
	{
		return false;
	}
	slot = &server->slots[cid];
	if (message != NULL)
	{
		if (length != sizeof(data) || qsc_memutils_are_equal(message, data, sizeof(data)) == false)
		{
			slot->invalid = true;
			return false;
		}
		slot->received += 1U;
	}
	if (slot->sent == 0U)
	{
		result = qsms_sync_send(state, data, sizeof(data), frame, sizeof(frame));
		if (result == qsms_sync_message)
		{
			slot->sent += 1U;
		}
		else if (result != qsms_sync_busy)
		{
			slot->invalid = true;
			return false;
		}
	}
	if (slot->requested == false && state->epoch == 0U)
	{
		result = qsms_sync_request(state, qsms_sync_kind_symmetric);
		if (result == qsms_sync_control)
		{
			slot->requested = true;
		}
		else if (result != qsms_sync_busy)
		{
			slot->invalid = true;
			return false;
		}
	}
	if (state->epoch > slot->epoch)
	{
		slot->epoch = (unsigned)state->epoch;
	}
	if (state->epoch >= 1U && slot->received >= 1U && slot->ready == false)
	{
		slot->ready = true;
		(void)atomic_fetch_add(&server->ready_count, 1U);
	}
	return atomic_load(&server->ready_count) < 2U;
}

/*! \brief Borrowed existing native listener and synchronized server test worker. */
typedef struct qsms_sync_test_server_args
{
	qsc_socket listener; /*!< Borrowed listening native socket. */
	const qsms_server_signature_key* identity; /*!< Borrowed server credential valid until joins. */
	qsms_sync_test_server_context* context; /*!< Shared per-session slot array. */
	qsms_errors result; /*!< Result of multi-client synchronized accept loop. */
} qsms_sync_test_server_args;

/*! \brief Run the multi-client synchronized server on a borrowed native listener.
* \param input: Mutable server test arguments.
* \return NULL after all accepted worker threads have drained.
*/
static void* qsms_sync_test_server_worker(void* input)
{
	qsms_sync_test_server_args* args = (qsms_sync_test_server_args*)input;
	args->result = qsms_sync_server_run(&args->listener, args->identity,
		qsms_sync_test_server_callback, args->context, 0U);
	return NULL;
}

/*! \brief Exercise concurrent Simplex workers, each with a full authenticated ratchet.
* \return True if two independent clients complete sessions and the pool safely drains.
*/
static bool qsms_sync_test_multiple_clients(void)
{
	qsms_sync_test_server_args server = { 0U };
	qsms_sync_test_server_context context = { 0U };
	qsms_sync_test_live_args clients[2] = { 0U };
	qsms_client_verification_key pub = { 0U };
	qsms_server_signature_key priv = { 0U };
	uint8_t keyid[QSMS_KEYID_SIZE] = { 0U };
	struct sockaddr_in addr = { 0U };
	socklen_t address_size;
	pthread_t server_thread;
	pthread_t client_thread1;
	pthread_t client_thread2;
	int listener;
	int clientfds[2] = { -1, -1 };
	unsigned completions;
	bool passed;

	qsms_generate_keypair(&pub, &priv, keyid);
	listener = socket(AF_INET, SOCK_STREAM, 0);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = htons(0U);
	address_size = sizeof(addr);
	if (listener < 0 || bind(listener, (const struct sockaddr*)&addr, address_size) != 0 ||
		listen(listener, 6) != 0 || getsockname(listener, (struct sockaddr*)&addr, &address_size) != 0)
	{
		fprintf(stderr, "MULTI-01: unable to create ephemeral listening TCP socket\n");
		return false;
	}
	qsc_socket_server_initialize(&server.listener);
	server.listener.connection = listener;
	server.listener.address_family = qsc_socket_address_family_ipv4;
	server.listener.connection_status = qsc_socket_state_listening;
	server.listener.socket_transport = qsc_socket_transport_stream;
	server.listener.socket_protocol = qsc_socket_protocol_tcp;
	server.identity = &priv;
	server.context = &context;
	server.result = qsms_error_invalid_request;
	if (pthread_create(&server_thread, NULL, qsms_sync_test_server_worker, &server) != 0)
	{
		return false;
	}
	for (size_t i = 0U; i < 2U; ++i)
	{
		clientfds[i] = socket(AF_INET, SOCK_STREAM, 0);
		if (clientfds[i] >= 0 && connect(clientfds[i], (struct sockaddr*)&addr, address_size) == 0)
		{
			qsc_socket_server_initialize(&clients[i].socket);
			clients[i].socket.connection = clientfds[i];
			clients[i].socket.connection_status = qsc_socket_state_connected;
			clients[i].socket.address_family = qsc_socket_address_family_ipv4;
			clients[i].socket.socket_protocol = qsc_socket_protocol_tcp;
			clients[i].socket.socket_transport = qsc_socket_transport_stream;
			clients[i].verification = &pub;
			clients[i].peer.server_ready_count = &context.ready_count;
		}
		else
		{
			fprintf(stderr, "MULTI-02: client %zu connection refused\n", i);
			qsms_server_quit();
			(void)pthread_join(server_thread, NULL);
			return false;
		}
	}
	if (pthread_create(&client_thread1, NULL, qsms_sync_test_live_worker, &clients[0]) != 0 ||
		pthread_create(&client_thread2, NULL, qsms_sync_test_live_worker, &clients[1]) != 0)
	{
		fprintf(stderr, "MULTI-03: worker startup failed\n");
		qsms_server_quit();
		(void)pthread_join(server_thread, NULL);
		return false;
	}
	(void)pthread_join(client_thread1, NULL);
	(void)pthread_join(client_thread2, NULL);
	qsms_server_quit();
	(void)pthread_join(server_thread, NULL);
	completions = 0U;
	for (size_t i = 0U; i < QSMS_CONNECTIONS_MAX; ++i)
	{
		if (context.slots[i].epoch >= 1U && context.slots[i].received >= 1U && context.slots[i].invalid == false)
		{
			completions += 1U;
		}
	}
	/* Cooperative per-session stop may race the peer's receive poll with normal EOF.
	 * Only permit that transport outcome after ratchet confirmation and data receipt. */
	passed = server.result == qsms_error_none && completions >= 2U &&
		(clients[0].peer.result == qsms_error_none || clients[0].peer.result == qsms_error_receive_failure) &&
		(clients[1].peer.result == qsms_error_none || clients[1].peer.result == qsms_error_receive_failure) &&
		clients[0].peer.bad == false && clients[1].peer.bad == false &&
		clients[0].peer.confirmed >= 1U && clients[1].peer.confirmed >= 1U &&
		clients[0].peer.messages >= 1U && clients[1].peer.messages >= 1U;
	fprintf(stderr, "MULTI diagnostics: server=%u clients=%u,%u confirmed=%u,%u server completed=%u\n",
		(unsigned)server.result, (unsigned)clients[0].peer.result, (unsigned)clients[1].peer.result,
		clients[0].peer.confirmed, clients[1].peer.confirmed, completions);
	for (size_t i = 0U; i < 2U; ++i)
	{
		(void)qsc_socket_close_socket(&clients[i].socket);
	}
	(void)qsc_socket_close_socket(&server.listener);
	qsc_memutils_secure_erase(&priv, sizeof(priv));
	return passed;
}


/*! \brief Reject a locally gated application send before encrypting or incrementing a sequence.
* \return True when traffic is blocked and both TX and RX counters are unchanged.
*/
static bool qsms_sync_test_busy_send_no_mutation(void)
{
	qsms_sync_test_peer a = { 0U };
	qsms_sync_test_peer b = { 0U };
	qsms_sync_state state = { 0U };
	uint8_t message[1U] = { 0xA7U };
	uint8_t frame[QSMS_HEADER_SIZE + QSMS_SIMPLEX_MACTAG_SIZE + sizeof(message)] = { 0U };
	qsms_sync_result result;
	bool passed;

	if (qsms_sync_test_pair_initialize(&a, &b) == false || qsms_sync_initialize(&state, &a.state) == false)
	{
		return false;
	}
	state.phase = qsms_sync_wait_drained;
	state.started = qsc_timerex_stopwatch_start();
	result = qsms_sync_send(&state, message, sizeof(message), frame, sizeof(frame));
	passed = result == qsms_sync_busy && a.state.txseq == 0U && a.state.rxseq == 0U &&
		state.phase == qsms_sync_wait_drained;
	qsms_sync_abort(&state);
	(void)qsc_socket_close_socket(&a.state.target);
	(void)qsc_socket_close_socket(&b.state.target);
	return passed;
}

/*! \brief Reject a validly authenticated but wrong-epoch barrier record.
* \return True on terminal rejection and no epoch advancement.
*/
static bool qsms_sync_test_authenticated_wrong_epoch(void)
{
	qsms_sync_test_peer a = { 0U };
	qsms_sync_test_peer b = { 0U };
	qsms_sync_state state = { 0U };
	qsms_network_packet packet = { 0U };
	uint8_t plaintext[QSMS_SYNC_CONTROL_SIZE] = { 0U };
	uint8_t cipher[QSMS_SYNC_CONTROL_SIZE + QSMS_SIMPLEX_MACTAG_SIZE] = { 0U };
	uint8_t header[QSMS_HEADER_SIZE] = { 0U };
	uint8_t output[1U] = { 0U };
	size_t written;
	qsms_sync_result result;
	bool passed;

	if (qsms_sync_test_pair_initialize(&a, &b) == false || qsms_sync_initialize(&state, &b.state) == false)
	{
		return false;
	}
	plaintext[0U] = QSMS_SYNC_REVISION;
	plaintext[1U] = 2U; /* PREPARE */
	plaintext[2U] = (uint8_t)qsms_sync_kind_symmetric;
	qsc_intutils_be64to8(plaintext + 4U, 2U); /* Expected first epoch is 1. */
	qsms_header_create(&packet, (qsms_flags)QSMS_SYNC_FLAG, 1U, sizeof(cipher));
	packet.pmessage = cipher;
	qsms_packet_header_serialize(&packet, header);
	qsc_rcs_set_associated(&a.state.txcpr, header, sizeof(header));
	if (qsc_rcs_transform(&a.state.txcpr, cipher, plaintext, sizeof(plaintext)) == false)
	{
		return false;
	}
	result = qsms_sync_process(&state, &packet, sizeof(cipher), output, sizeof(output), &written);
	passed = result == qsms_sync_failed && state.phase == qsms_sync_terminal && state.epoch == 0U && written == 0U;
	(void)qsc_socket_close_socket(&a.state.target);
	(void)qsc_socket_close_socket(&b.state.target);
	return passed;
}

/*! \brief Expire an in-flight owner transaction by injecting an old monotonic deadline origin.
* \return True when polling terminates and disposes an unconfirmed transaction.
*/
static bool qsms_sync_test_elapsed_transaction_abort(void)
{
	qsms_sync_test_peer a = { 0U };
	qsms_sync_test_peer b = { 0U };
	qsms_sync_state state = { 0U };
	bool passed;

	if (qsms_sync_test_pair_initialize(&a, &b) == false || qsms_sync_initialize(&state, &a.state) == false)
	{
		return false;
	}
	state.phase = qsms_sync_wait_drained;
	state.started = 1U;
	state.disposition = qsms_sync_pending;
	passed = qsms_sync_poll(&state) == false && state.phase == qsms_sync_terminal &&
		state.disposition == qsms_sync_request_failed;
	(void)qsc_socket_close_socket(&a.state.target);
	(void)qsc_socket_close_socket(&b.state.target);
	return passed;
}

/*! \brief Reject invalid and expired trust before using a borrowed connected socket.
* \return True when credentials are rejected and socket descriptor ownership remains unchanged.
*/
static bool qsms_sync_test_invalid_credentials(void)
{
	qsms_client_verification_key peer = { 0U };
	qsc_socket socket = { 0U };
	qsms_sync_test_peer callback_state = { 0U };
	qsms_errors invalid;
	qsms_errors expired;

	socket.connection = 40;
	socket.connection_status = qsc_socket_state_connected;
	peer.expiration = qsc_timestamp_datetime_utc() + 1000U;
	invalid = qsms_sync_initiate(&socket, &peer, qsms_sync_test_callback, &callback_state,
		0U, qsms_sync_kind_none);
	qsc_memutils_copy(peer.config, (const uint8_t*)QSMS_CONFIG_STRING, QSMS_CONFIG_SIZE);
	peer.expiration = 1U;
	expired = qsms_sync_initiate(&socket, &peer, qsms_sync_test_callback, &callback_state,
		0U, qsms_sync_kind_none);
	return invalid == qsms_error_unknown_protocol && expired == qsms_error_key_expired && socket.connection == 40 &&
		socket.connection_status == qsc_socket_state_connected;
}

/*! \brief Sequential test runner with independently reported named tests.
* \return EXIT_SUCCESS when all selected regression checks passed.
*/
int main(void)
{
	unsigned pass = 0U;
	unsigned fail = 0U;
	puts("QSMS-04B synchronized ratchet: Linux socketpair qualification");
	if (qsms_sync_test_crossed_manual() == true)
	{
		puts("PASS: crossed symmetric ratchet requests and binary exchange");
		pass++;
	}
	else
	{
		puts("FAIL: crossed symmetric ratchet requests and binary exchange");
		fail++;
	}
	if (qsms_sync_test_automatic_rekey() == true)
	{
		puts("PASS: automatic synchronized ratchets across two epochs");
		pass++;
	}
	else
	{
		puts("FAIL: automatic synchronized ratchets across two epochs");
		fail++;
	}
	if (qsms_sync_test_legacy_entry_rejected() == true)
	{
		puts("PASS: legacy ratchet sender rejected without sequence mutation");
		pass++;
	}
	else
	{
		puts("FAIL: legacy ratchet sender rejection");
		fail++;
	}
	if (qsms_sync_test_corrupt_control() == true)
	{
		puts("PASS: malformed authenticated-control record fails closed");
		pass++;
	}
	else
	{
		puts("FAIL: malformed authenticated-control record is not terminal");
		fail++;
	}
	if (qsms_sync_test_tcp_ipv4() == true)
	{
		puts("PASS: native IPv4 TCP handshake, binary traffic and confirmed ratchet");
		pass++;
	}
	else
	{
		puts("FAIL: native IPv4 TCP handshake or synchronized ratchet");
		fail++;
	}
	if (qsms_sync_test_tcp_ipv6() == true)
	{
		puts("PASS: native IPv6 TCP handshake, binary traffic and confirmed ratchet");
		pass++;
	}
	else
	{
		puts("FAIL: native IPv6 TCP handshake or synchronized ratchet");
		fail++;
	}
	if (qsms_sync_test_multiple_clients() == true)
	{
		puts("PASS: simultaneous authenticated multi-client server sessions and synchronized ratchets");
		pass++;
	}
	else
	{
		puts("FAIL: simultaneous authenticated multi-client server sessions or worker drain");
		fail++;
	}
	if (qsms_sync_test_busy_send_no_mutation() == true)
	{
		puts("PASS: post-drain application send rejected without state mutation");
		pass++;
	}
	else
	{
		puts("FAIL: post-drain application send admission control");
		fail++;
	}
	if (qsms_sync_test_authenticated_wrong_epoch() == true)
	{
		puts("PASS: authenticated wrong-epoch control rejected and terminated");
		pass++;
	}
	else
	{
		puts("FAIL: authenticated wrong-epoch control validation");
		fail++;
	}
	if (qsms_sync_test_elapsed_transaction_abort() == true)
	{
		puts("PASS: expired ratchet transaction fails closed");
		pass++;
	}
	else
	{
		puts("FAIL: expired ratchet transaction handling");
		fail++;
	}
	if (qsms_sync_test_invalid_credentials() == true)
	{
		puts("PASS: wrong and expired credentials rejected before socket mutation");
		pass++;
	}
	else
	{
		puts("FAIL: credential validation before socket ownership admission");
		fail++;
	}
	printf("Summary: %u PASS / %u FAIL\n", pass, fail);
	return fail == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
}
