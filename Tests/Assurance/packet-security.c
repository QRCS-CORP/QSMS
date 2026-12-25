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
#include "memutils.h"
#include "rcs.h"
#include <stdio.h>
#include <stdlib.h>

/*!
* \brief Report a named assertion group.
* \param name: NUL-terminated descriptive test name.
* \param result: True only when all group assertions hold.
* \return: True on success.
*/
static bool test_report(const char* name, bool result)
{
	printf("%s: %s\n", name, result == true ? "PASS" : "FAIL");
	return result;
}

/*!
* \brief Verify wire header roundtrip and preservation of caller-owned payload storage.
* \return: True if all fields and the destination pointer are preserved.
*/
static bool test_header_roundtrip(void)
{
	uint8_t payload[1U] = { 0U };
	uint8_t header[QSMS_HEADER_SIZE] = { 0U };
	qsms_network_packet source = { 0U };
	qsms_network_packet target = { 0U };

	source.flag = qsms_flag_encrypted_message;
	source.msglen = UINT32_MAX;
	source.sequence = UINT64_MAX;
	source.utctime = 0x0123456789ABCDEFULL;
	target.pmessage = payload;
	qsms_packet_header_serialize(&source, header);
	qsms_packet_header_deserialize(header, &target);

	return target.flag == source.flag && target.msglen == source.msglen &&
		target.sequence == source.sequence && target.utctime == source.utctime &&
		target.pmessage == payload;
}

/*!
* \brief Verify timestamp range guards and acceptance of a fresh timestamp.
* \return: True if fresh time is accepted and both arithmetic boundaries are rejected.
*/
static bool test_timestamp_bounds(void)
{
	qsms_network_packet packet = { 0U };
	bool res;

	qsms_packet_set_utc_time(&packet);
	res = qsms_packet_time_valid(&packet);
	packet.utctime = 0U;
	res = !qsms_packet_time_valid(&packet) && res;
	packet.utctime = UINT64_MAX;
	res = !qsms_packet_time_valid(&packet) && res;

	return res;
}

/*!
* \brief Verify invalid packet lengths and exhausted sequence do not reach encryption.
* \return: True if each rejection preserves packet storage and sequence.
*/
static bool test_encrypt_rejection(void)
{
	qsms_connection_state state = { 0U };
	qsms_network_packet packet = { 0U };
	uint8_t payload[1U] = { 0xA5U };
	uint8_t message[QSMS_MESSAGE_MAX] = { 0U };
	bool res;

	state.exflag = qsms_flag_session_established;
	packet.pmessage = payload;
	res = qsms_packet_encrypt(&state, &packet, message, 0U) == qsms_error_invalid_input;
	/* The accessible input is deliberately larger than the permitted plaintext extent. */
	res = (qsms_packet_encrypt(&state, &packet, message, QSMS_MESSAGE_MAX) == qsms_error_invalid_input) && res;
	res = (state.txseq == 0U && payload[0U] == 0xA5U) && res;
	state.txseq = UINT64_MAX;
	res = (qsms_packet_encrypt(&state, &packet, message, 1U) == qsms_error_channel_down) && res;
	res = (state.txseq == UINT64_MAX && payload[0U] == 0xA5U) && res;

	return res;
}

/*!
* \brief Verify authenticated delivery, replay rejection and terminal authentication failure.
* \return: True if plaintext appears only for the authenticated record, replay is rejected,
* and corrupted authentication does not advance the receive sequence or deliver data.
* \note Uses synthetic test-only keys and caller-owned states; no sockets or shared state.
*/
static bool test_authenticated_packet(void)
{
	qsms_connection_state sender = { 0U };
	qsms_connection_state receiver = { 0U };
	qsms_network_packet packet = { 0U };
	qsc_rcs_keyparams kp = { 0U };
	uint8_t key[QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE] = { 0U };
	uint8_t nonce[QSMS_NONCE_SIZE] = { 0U };
	uint8_t message[4U] = { 0x91U, 0x23U, 0xA6U, 0x41U };
	uint8_t decrypted[sizeof(message)] = { 0U };
	uint8_t payload[sizeof(message) + QSMS_SIMPLEX_MACTAG_SIZE] = { 0U };
	uint8_t sentinel[sizeof(message)] = { 0xA5U, 0xA5U, 0xA5U, 0xA5U };
	size_t len;
	bool res;

	key[0U] = 0x11U;
	nonce[0U] = 0x22U;
	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
	qsc_rcs_initialize(&sender.txcpr, &kp, true);
	qsc_rcs_initialize(&receiver.rxcpr, &kp, false);
	sender.exflag = qsms_flag_session_established;
	receiver.exflag = qsms_flag_session_established;
	packet.pmessage = payload;
	len = 0U;
	res = qsms_packet_encrypt(&sender, &packet, message, sizeof(message)) == qsms_error_none;
	res = (qsms_packet_decrypt(&receiver, decrypted, &len, &packet) == qsms_error_none) && res;
	res = (len == sizeof(message) && receiver.rxseq == 1U &&
		qsc_memutils_are_equal(decrypted, message, sizeof(message))) && res;
	qsc_memutils_copy(decrypted, sentinel, sizeof(decrypted));
	res = (qsms_packet_decrypt(&receiver, decrypted, &len, &packet) == qsms_error_packet_unsequenced) && res;
	res = (len == 0U && receiver.rxseq == 1U &&
		qsc_memutils_are_equal(decrypted, sentinel, sizeof(decrypted))) && res;

	res = (qsms_packet_encrypt(&sender, &packet, message, sizeof(message)) == qsms_error_none) && res;
	payload[sizeof(payload) - 1U] ^= 1U;
	res = (qsms_packet_decrypt(&receiver, decrypted, &len, &packet) == qsms_error_authentication_failure) && res;
	res = (len == 0U && receiver.rxseq == 1U && receiver.exflag == qsms_flag_none &&
		qsc_memutils_are_equal(decrypted, sentinel, sizeof(decrypted))) && res;
	qsc_rcs_dispose(&sender.txcpr);
	qsc_rcs_dispose(&receiver.rxcpr);
	qsc_memutils_secure_erase(key, sizeof(key));

	return res;
}

/*!
* \brief Run the residual packet guard tests as distinct named groups.
* \return: EXIT_SUCCESS only if all four tests pass.
*/
int main(void)
{
	size_t n = 0U;

	printf("QSMS PSAAS residual packet security tests\n");
	if (test_report("Wire header field boundaries", test_header_roundtrip()) == true)
	{
		++n;
	}
	if (test_report("Timestamp arithmetic boundaries", test_timestamp_bounds()) == true)
	{
		++n;
	}
	if (test_report("Invalid plaintext extent and sequence exhaustion", test_encrypt_rejection()) == true)
	{
		++n;
	}
	if (test_report("Authenticated delivery, replay and failed-tag suppression", test_authenticated_packet()) == true)
	{
		++n;
	}

	printf("Summary: %zu/4 passed\n", n);
	return n == 4U ? EXIT_SUCCESS : EXIT_FAILURE;
}
