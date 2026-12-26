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

#include "qsms.h"
#include "ratchet_sync.h"
#include "acp.h"
#include "async.h"
#include "memutils.h"
#include "socketserver.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

/*! \brief One-based allocation failure countdown, zero disables injection; test-thread only. */
static size_t fail_allocate;
/*! \brief Count observed injected allocation failures. */
static size_t allocation_faults;
/*! \brief Enable the entropy fault in the test thread. */
static bool fail_entropy;
/*! \brief Count observed entropy faults. */
static size_t entropy_faults;
/*! \brief Enable the transport send fault in the test thread. */
static bool fail_send;
/*! \brief Count observed transport send faults. */
static size_t send_faults;

/*! \brief Real QSC allocator. \param length Requested size. \return Owned allocation or NULL. */
void* __real_qsc_memutils_malloc(size_t length);
/*! \brief Real ACP generator. \param output Writable output. \param length Output size. \return True on success. */
bool __real_qsc_acp_generate(uint8_t* output, size_t length);
/*! \brief Real socket send. \param sock Borrowed socket. \param input Readable bytes. \param length Byte count. \param flag Send flag. \return Bytes sent. */
size_t __real_qsc_socket_send(const qsc_socket* sock, const uint8_t* input, size_t length, qsc_socket_send_flags flag);

/*! \brief Fail the selected allocation; otherwise use the real QSC allocator.
* \param length Requested allocation size in bytes.
* \return Owned memory or NULL at the selected fault.
*/
void* __wrap_qsc_memutils_malloc(size_t length)
{
	if (fail_allocate != 0U)
	{
		--fail_allocate;
		if (fail_allocate == 0U)
		{
			++allocation_faults;
			return NULL;
		}
	}

	return __real_qsc_memutils_malloc(length);
}

/*! \brief Simulate a failed entropy provider without delivering random bytes.
* \param output Writable storage of length bytes.
* \param length Requested byte count.
* \return False for injected provider failure; otherwise actual provider result.
*/
bool __wrap_qsc_acp_generate(uint8_t* output, size_t length)
{
	if (fail_entropy == true)
	{
		++entropy_faults;
		return false;
	}

	return __real_qsc_acp_generate(output, length);
}

/*! \brief Simulate a hard send failure after encryption.
* \param sock Borrowed connected socket.
* \param input Readable buffer of length bytes.
* \param length Accessible bytes.
* \param flag Send flags.
* \return Zero for injected failure, otherwise actual send result.
*/
size_t __wrap_qsc_socket_send(const qsc_socket* sock, const uint8_t* input, size_t length, qsc_socket_send_flags flag)
{
	if (fail_send == true)
	{
		++send_faults;
		qsc_socket_set_last_error(qsc_socket_exception_success);
		return 0U;
	}

	return __real_qsc_socket_send(sock, input, length, flag);
}

/*! \brief Verify encode allocation failure and decode failure leave caller buffers unchanged.
* \return True if the injected allocation faults were reached and both outputs remained unchanged.
*/
static bool test_credential_allocation(void)
{
	qsms_client_verification_key src = { 0U };
	qsms_client_verification_key dst;
	qsms_client_verification_key sentinel;
	char* text;
	size_t capacity;
	size_t length;
	size_t before;
	bool res;

	src.expiration = 2051222400ULL;
	capacity = qsms_public_key_encoding_size();
	text = qsc_memutils_malloc(capacity);
	if (text == NULL)
	{
		return false;
	}
	qsc_memutils_set_value(text, capacity, 0xA5U);
	before = allocation_faults;
	fail_allocate = 1U;
	res = qsms_public_key_encode(text, capacity, &src) == 0U && allocation_faults == before + 1U;
	fail_allocate = 0U;
	for (size_t i = 0U; i < capacity; ++i)
	{
		res = res && (uint8_t)text[i] == 0xA5U;
	}
	length = qsms_public_key_encode(text, capacity, &src);
	qsc_memutils_set_value(&sentinel, sizeof(sentinel), 0xA5U);
	qsc_memutils_copy(&dst, &sentinel, sizeof(dst));
	if (length != 0U)
	{
		before = allocation_faults;
		fail_allocate = 1U;
		res = (qsms_public_key_decode(&dst, text, length) == false && allocation_faults == before + 1U) && res;
		fail_allocate = 0U;
		res = qsc_memutils_are_equal((const uint8_t*)&dst, (const uint8_t*)&sentinel, sizeof(dst)) && res;
	}
	else
	{
		res = false;
	}
	qsc_memutils_alloc_free(text);
	return res;
}

/*! \brief Verify failed entropy in the actual key generation path clears both outputs.
* \return True if key generation reached injected failure and published no credential.
*/
static bool test_entropy(void)
{
	qsms_client_verification_key pub;
	qsms_server_signature_key priv;
	uint8_t id[QSMS_KEYID_SIZE] = { 0U };
	size_t before;

	qsc_memutils_set_value(&pub, sizeof(pub), 0xA5U);
	qsc_memutils_set_value(&priv, sizeof(priv), 0xA5U);
	before = entropy_faults;
	fail_entropy = true;
	qsms_generate_keypair(&pub, &priv, id);
	fail_entropy = false;

	return entropy_faults > before && qsc_memutils_zeroed(&pub, sizeof(pub)) && qsc_memutils_zeroed(&priv, sizeof(priv));
}

/*! \brief Set up a test-only established directional cipher and connected local socket.
* \param connection: Writable unused native state.
* \param sockets: Writable two-descriptor array; caller closes descriptors on success.
* \return True on fixture creation.
*/
static bool fixture_initialize(qsms_connection_state* connection, int sockets[2U])
{
	qsc_rcs_keyparams kp = { 0U };
	uint8_t key[QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE] = { 0U };
	uint8_t nonce[QSMS_NONCE_SIZE] = { 0U };

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
	{
		return false;
	}
	qsc_socket_server_initialize(&connection->target);
	connection->target.connection = sockets[0U];
	connection->target.connection_status = qsc_socket_state_connected;
	connection->target.socket_transport = qsc_socket_transport_stream;
	connection->exflag = qsms_flag_session_established;
	key[0U] = 0x36U;
	nonce[0U] = 0x71U;
	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
	qsc_rcs_initialize(&connection->txcpr, &kp, true);
	nonce[0U] = 0x72U;
	qsc_rcs_initialize(&connection->rxcpr, &kp, false);
	qsc_memutils_set_value(connection->rtcs, sizeof(connection->rtcs), 0x42U);
	qsc_memutils_secure_erase(key, sizeof(key));
	return true;
}

/*! \brief Release fixture resources; the exclusive owner may already have disposed the ciphers.
* \param connection: Borrowed fixture state.
* \param sockets: Two owned descriptors from successful fixture_initialize.
*/
static void fixture_dispose(qsms_connection_state* connection, int sockets[2U])
{
	qsc_rcs_dispose(&connection->txcpr);
	qsc_rcs_dispose(&connection->rxcpr);
	close(sockets[0U]);
	close(sockets[1U]);
}

/*! \brief Unexpected callback during allocation failure; mark invocation.
* \param state Borrowed owner state. \param context Pointer to caller-owned bool.
* \param message Borrowed input or NULL. \param length Input length.
* \return False to stop the owner.
*/
static bool owner_callback(qsms_sync_state* state, void* context, const uint8_t* message, size_t length)
{
	(void)state;
	(void)message;
	(void)length;
	*(bool*)context = true;
	return false;
}

/*! \brief Verify owner allocation failure tears down the session and never calls the owner.
* \param index One-based receive allocation to fail.
* \return True if allocation failure was observed, callback not invoked and secrets cleared.
*/
static bool test_owner_allocation(size_t index)
{
	qsms_connection_state connection = { 0U };
	int sockets[2U] = { -1, -1 };
	bool called = false;
	bool res;
	size_t before;

	if (fixture_initialize(&connection, sockets) == false)
	{
		return false;
	}
	before = allocation_faults;
	fail_allocate = index;
	res = qsms_sync_run(&connection, owner_callback, &called, 0U, qsms_sync_kind_none) == qsms_error_memory_allocation;
	fail_allocate = 0U;
	res = res && allocation_faults == before + 1U && called == false &&
		connection.exflag == qsms_flag_none && qsc_memutils_zeroed(connection.rtcs, sizeof(connection.rtcs));
	fixture_dispose(&connection, sockets);
	return res;
}

/*! \brief Verify failure after encryption terminates owner and erases the scratch frame.
* \return True if injected send is reached, then terminal state and scratch erasure observed.
*/
static bool test_transport_failure(void)
{
	qsms_connection_state connection = { 0U };
	qsms_sync_state state = { 0U };
	uint8_t message[4U] = { 1U, 2U, 3U, 4U };
	uint8_t frame[QSMS_HEADER_SIZE + QSMS_SIMPLEX_MACTAG_SIZE + sizeof(message)] = { 0U };
	int sockets[2U] = { -1, -1 };
	size_t before;
	bool res;

	if (fixture_initialize(&connection, sockets) == false)
	{
		return false;
	}
	res = qsms_sync_initialize(&state, &connection);
	if (res == true)
	{
		before = send_faults;
		fail_send = true;
		res = qsms_sync_send(&state, message, sizeof(message), frame, sizeof(frame)) == qsms_sync_failed;
		fail_send = false;
		res = res && send_faults == before + 1U && state.phase == qsms_sync_terminal &&
			connection.exflag == qsms_flag_none && qsc_memutils_zeroed(connection.rtcs, sizeof(connection.rtcs)) &&
			qsc_memutils_zeroed(frame, sizeof(frame));
	}
	fixture_dispose(&connection, sockets);
	return res;
}

/*! \brief Emit a named result. \param name NUL-terminated group name. \param value Group success. \return 1 on success; 0 otherwise. */
static size_t report(const char* name, bool value)
{
	printf("%s: %s\n", name, value == true ? "PASS" : "FAIL");
	return value == true ? 1U : 0U;
}

/*! \brief Run named fault groups sequentially. \return Success only when all groups pass. */
int main(void)
{
	size_t passed = 0U;

	printf("QSMS PSAAS protocol fault qualification\n");
	passed += report("Credential encoder and decoder allocation failure", test_credential_allocation());
	passed += report("Signature key generation entropy failure", test_entropy());
	passed += report("Owner initial frame allocation failure", test_owner_allocation(1U));
	passed += report("Owner plaintext allocation failure", test_owner_allocation(2U));
	passed += report("Post-encryption transport send failure", test_transport_failure());
	printf("Summary: %zu/5 passed\n", passed);
	return passed == 5U ? EXIT_SUCCESS : EXIT_FAILURE;
}
