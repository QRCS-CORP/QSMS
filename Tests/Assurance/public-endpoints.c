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

/*!
* \file public-endpoints.c
* \brief Linux process-isolated qualification with inherited TCP endpoints and a private local control channel.
*/
#include "qsms.h"
#include "ratchet_sync.h"
#include "transport.h"
#include "intutils.h"
#include "memutils.h"
#include "socketserver.h"
#include "timestamp.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

/*! \brief Local role state for one single-threaded process. */
typedef struct endpoint_state
{
	int control; /*!< Borrowed private socket for provisioning and completion only. */
	uint8_t role; /*!< Zero for initiator, one for responder. */
	uint8_t session; /*!< Address family marker included in the authenticated payload. */
	size_t sent; /*!< Number of epochs with an outbound message. */
	size_t received; /*!< Number of authenticated messages checked. */
	bool requested; /*!< True once the initiator requests a transition. */
	bool complete; /*!< True only after both endpoints report completion. */
	bool entered; /*!< True on any owner callback. */
} endpoint_state;

/*! \brief Disposable process-local signing identity, erased before exit. */
static qsms_server_signature_key identity;
/*! \brief Peer verification credential received over the local provisioning channel. */
static qsms_client_verification_key peer;
/*! \brief One-based admission allocation to fail, zero during normal operation. */
static size_t fail_at;
/*! \brief Process-local allocation attempts while the injection is armed. */
static size_t attempts;

/*!
* \brief Forward to the linked QSC allocator. Only used by the single-threaded fixture.
* \param count Number of elements.
* \param length Bytes per element.
* \return Caller-owned storage or NULL on failure.
*/
void* __real_qsc_memutils_calloc(size_t count, size_t length);

/*!
* \brief Apply one allocation failure in the calling endpoint. No other thread uses the hook.
* \param count Number of elements.
* \param length Bytes per element.
* \return Caller-owned QSC allocation or NULL for a failed request.
*/
void* __wrap_qsc_memutils_calloc(size_t count, size_t length)
{
	if (fail_at != 0U)
	{
		++attempts;

		if (attempts == fail_at)
		{
			return NULL;
		}
	}

	return __real_qsc_memutils_calloc(count, length);
}

/*!
* \brief Exchange public records or completion bytes on the dedicated local socket.
* \param fd Borrowed blocking descriptor with one reader and one writer.
* \param src Readable local record, disjoint from dst.
* \param dst Writable remote record.
* \param length Exact size in bytes of each record.
* \return True after a complete transfer. A short transfer fails the case.
*/
static bool exchange(int fd, const void* src, void* dst, size_t length)
{
	return send(fd, src, length, MSG_NOSIGNAL) == (ssize_t)length &&
		recv(fd, dst, length, MSG_WAITALL) == (ssize_t)length;
}


/*!
* \brief Exchange a distinct binary record in each direction before and after a transition.
* \param state Borrowed owner state valid only on the calling thread.
* \param context Exclusive endpoint_state for this session.
* \param message Borrowed authenticated payload or NULL for an owner tick.
* \param length Readable payload extent in bytes.
* \return False on failure or after the final peer barrier. Only the latter sets complete.
*/
static bool observe(qsms_sync_state* state, void* context, const uint8_t* message, size_t length)
{
	endpoint_state* ep;
	uint8_t value[5U] = { 0xC7U, 0U, 0U, 0U, 0U };
	uint8_t frame[QSMS_HEADER_SIZE + QSMS_SIMPLEX_MACTAG_SIZE + sizeof(value)] = { 0U };
	uint8_t other;
	size_t epoch;

	ep = (endpoint_state*)context;
	ep->entered = true;

	if (state->epoch > 1U || fail_at != 0U)
	{
		return false;
	}

	epoch = (size_t)state->epoch;
	value[1U] = ep->session;
	value[2U] = (uint8_t)epoch;
	value[3U] = (uint8_t)(1U - ep->role);

	if (message != NULL)
	{
		if (length != sizeof(value) || ep->received != epoch ||
			qsc_intutils_verify(message, value, sizeof(value)) != 0)
		{
			return false;
		}

		++ep->received;
	}

	if (state->phase == qsms_sync_idle)
	{
		if (ep->sent == epoch)
		{
			value[3U] = ep->role;

			if (qsms_sync_send(state, value, sizeof(value), frame, sizeof(frame)) != qsms_sync_message)
			{
				return false;
			}

			++ep->sent;
		}

		if (ep->received == 2U && ep->sent == 2U)
		{
			ep->complete = exchange(ep->control, &ep->session, &other, sizeof(other)) && other == ep->session;
			return false;
		}

		if (ep->role == 0U && epoch == 0U && ep->received == 1U && ep->requested == false)
		{
			if (qsms_sync_request(state, qsms_sync_kind_symmetric) != qsms_sync_control)
			{
				return false;
			}

			ep->requested = true;
		}
	}

	return true;
}

/*!
* \brief Exercise one admission path on a newly connected socket in this process.
* \param fd Owned connected TCP descriptor, closed here.
* \param ep Exclusive local role state. Counters are reset for each fresh owner.
* \param session Address family marker, 4 or 6.
* \param fault One-based calloc failure point or zero to complete an exchange.
* \return True only for the expected owner status and callback observations.
*/
static bool session_check(int fd, endpoint_state* ep, uint8_t session, size_t fault)
{
	qsc_socket sock = { 0U };
	qsms_errors result;
	bool ok;

	qsc_socket_server_initialize(&sock);
	sock.connection = fd;
	sock.connection_status = qsc_socket_state_connected;
	sock.address_family = session == 4U ? qsc_socket_address_family_ipv4 : qsc_socket_address_family_ipv6;
	sock.socket_transport = qsc_socket_transport_stream;
	sock.socket_protocol = qsc_socket_protocol_tcp;
	ep->session = session;
	ep->sent = 0U;
	ep->received = 0U;
	ep->entered = false;
	ep->complete = false;
	ep->requested = false;
	attempts = 0U;
	fail_at = fault;

	if (ep->role == 0U)
	{
		result = qsms_sync_initiate(&sock, &peer, observe, ep, 0U, qsms_sync_kind_none);
	}
	else
	{
		result = qsms_sync_respond(&sock, &identity, observe, ep, 0U, qsms_sync_kind_none);
	}

	fail_at = 0U;
	ok = (close(fd) == 0);

	if (fault != 0U)
	{
		ok = ok && attempts == 2U && result == qsms_error_memory_allocation && ep->entered == false;
	}
	else
	{
		ok = ok && ep->complete && result == qsms_error_none && (ep->role != 0U || ep->requested);
	}

	if (ok == false)
	{
		fprintf(stderr, "Role %u family %u fault %zu status %d allocations %zu sent %zu received %zu\n",
			(unsigned)ep->role, (unsigned)session, fault, (int)result, attempts, ep->sent, ep->received);
	}

	return ok;
}

/*!
* \brief Check incomplete established frame handling on a private local stream.
* \param timeout True to retain the writer through the production deadline, false to deliver EOF.
* \return True when a partial header is rejected at the expected boundary and both sockets close.
*/
static bool partial_header(bool timeout)
{
	qsc_socket sock = { 0U };
	int pair[2U];
	uint8_t header[QSMS_HEADER_SIZE] = { 0U };
	uint8_t byte = 1U;
	uint64_t start;
	bool ok;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
	{
		return false;
	}

	qsc_socket_server_initialize(&sock);
	sock.connection = pair[0U];
	sock.connection_status = qsc_socket_state_connected;
	sock.socket_transport = qsc_socket_transport_stream;
	start = 0U;
	ok = send(pair[1U], &byte, sizeof(byte), MSG_NOSIGNAL) == 1;

	if (timeout == false)
	{
		ok = (shutdown(pair[1U], SHUT_WR) == 0) && ok;
	}

	if (ok)
	{
		ok = qsms_transport_header(&sock, header, &start) == 0U && start != 0U && header[0U] == byte;

		if (ok && timeout)
		{
			ok = qsc_timerex_stopwatch_elapsed(start) >= QSMS_FRAME_TIMEOUT;
		}
	}

	ok = (close(pair[0U]) == 0) && ok;
	ok = (close(pair[1U]) == 0) && ok;

	return ok;
}

/*!
* \brief Connection admission allocation on one isolated stream.
* \param fd Owned connected socket, closed on return.
* \param ep Exclusive process-local role state.
* \return True when the expected result and cleanup are observed.
*/
static bool test_connection_admission(int fd, endpoint_state* ep)
{
	return session_check(fd, ep, 4U, 1U);
}

/*!
* \brief Handshake admission allocation on one isolated stream.
* \param fd Owned connected socket, closed on return.
* \param ep Exclusive process-local role state.
* \return True when the expected result and cleanup are observed.
*/
static bool test_handshake_admission(int fd, endpoint_state* ep)
{
	return session_check(fd, ep, 4U, 2U);
}

/*!
* \brief IPv4 recovery and authenticated transition on one isolated stream.
* \param fd Owned connected socket, closed on return.
* \param ep Exclusive process-local role state.
* \return True when the expected result and cleanup are observed.
*/
static bool test_ipv4_recovery(int fd, endpoint_state* ep)
{
	return session_check(fd, ep, 4U, 0U);
}

/*!
* \brief IPv6 fresh session and authenticated transition on one isolated stream.
* \param fd Owned connected socket, closed on return.
* \param ep Exclusive process-local role state.
* \return True when the expected result and cleanup are observed.
*/
static bool test_ipv6_reconnect(int fd, endpoint_state* ep)
{
	return session_check(fd, ep, 6U, 0U);
}

/*!
* \brief Partial header EOF on one isolated stream.
* \return True when the expected result and cleanup are observed.
*/
static bool test_partial_eof(void)
{
	return partial_header(false);
}

/*!
* \brief Partial header deadline on one isolated stream.
* \return True when the expected result and cleanup are observed.
*/
static bool test_partial_deadline(void)
{
	return partial_header(true);
}

/*!
* \brief Report one distinct group from the calling process.
* \param name Borrowed NUL-terminated group name.
* \param ok True for a completed group with every assertion satisfied.
* \return One on success, zero on failure.
*/
static size_t report(const char* name, bool ok)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", name);

	if (ok == false)
	{
		fprintf(stderr, "Contract failed in %s\n", name);
	}

	return ok ? 1U : 0U;
}

/*!
* \brief Parse a launcher-supplied descriptor number.
* \param arg Borrowed NUL-terminated decimal text.
* \return Open descriptor number supplied by the launcher, or -1 on malformed text.
*/
static int descriptor(const char* arg)
{
	char* end;
	long value;

	errno = 0;
	value = strtol(arg, &end, 10);

	if (errno != 0 || end == arg || *end != '\0' || value < 3L || value > INT_MAX)
	{
		return -1;
	}

	return (int)value;
}

/*!
* \brief Run the named admission, recovery and transport groups sequentially on Linux.
* \param argc Seven arguments including the executable name.
* \param argv Borrowed program name, role, control descriptor and four owned TCP descriptors.
* \return EXIT_SUCCESS only for the complete process-local group set.
*/
int main(int argc, char** argv)
{
	endpoint_state ep = { 0U };
	qsms_client_verification_key local = { 0U };
	uint8_t id[QSMS_KEYID_SIZE] = { 0U };
	size_t passed;
	int first;
	int second;
	int ipv4;
	int ipv6;
	bool ready;

	if (argc != 7 || (argv[1U][0U] != '0' && argv[1U][0U] != '1') || argv[1U][1U] != '\0')
	{
		return EXIT_FAILURE;
	}

	ep.role = (uint8_t)(argv[1U][0U] - '0');
	ep.control = descriptor(argv[2U]);
	first = descriptor(argv[3U]);
	second = descriptor(argv[4U]);
	ipv4 = descriptor(argv[5U]);
	ipv6 = descriptor(argv[6U]);

	if (ep.control < 0 || first < 0 || second < 0 || ipv4 < 0 || ipv6 < 0)
	{
		return EXIT_FAILURE;
	}

	printf("QSMS independent endpoint qualification, role %u\n", (unsigned)ep.role);
	passed = 0U;
	id[0U] = ep.role == 0U ? 0x11U : 0x22U;
	if (ep.role == 1U)
	{
		qsms_generate_keypair(&local, &identity, id);
		ready = identity.expiration != 0U && send(ep.control, &local, sizeof(local), MSG_NOSIGNAL) == (ssize_t)sizeof(local);
	}
	else
	{
		ready = recv(ep.control, &peer, sizeof(peer), MSG_WAITALL) == (ssize_t)sizeof(peer) && peer.keyid[0U] == 0x22U;
	}

	if (ready)
	{
		passed += report("Connection admission allocation", test_connection_admission(first, &ep));
		passed += report("Handshake admission allocation", test_handshake_admission(second, &ep));
		passed += report("IPv4 recovery and authenticated transition", test_ipv4_recovery(ipv4, &ep));
		passed += report("IPv6 fresh session and authenticated transition", test_ipv6_reconnect(ipv6, &ep));
	}
	else
	{
		fprintf(stderr, "Disposable peer provisioning failed\n");
		(void)close(first);
		(void)close(second);
		(void)close(ipv4);
		(void)close(ipv6);
	}

	qsc_memutils_secure_erase(&identity, sizeof(identity));
	(void)close(ep.control);

	if (ep.role == 0U)
	{
		passed += report("Partial header EOF", test_partial_eof());
		passed += report("Partial header deadline", test_partial_deadline());
	}

	printf("Summary %zu/%u\n", passed, ep.role == 0U ? 6U : 4U);

	return passed == (ep.role == 0U ? 6U : 4U) ? EXIT_SUCCESS : EXIT_FAILURE;
}
