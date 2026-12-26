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
#include "async.h"
#include "memutils.h"
#include "socketserver.h"
#include "intutils.h"
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

/*!
* \brief Exercise authenticated control/state input using the production exclusive owner.
* \param data Input buffer owned by libFuzzer.
* \param size Accessible input size; bounded to four control records per invocation.
* \return Zero on normal acceptance/rejection, abort on an output or terminal-state oracle violation.
* \note Test-only credential and directional RCS states; no public network, no actual peer KEX.
*/
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	qsms_connection_state connection = { 0U };
	qsms_sync_state state = { 0U };
	qsms_network_packet packet = { 0U };
	qsc_rcs_state peer = { 0U };
	qsc_rcs_keyparams kp = { 0U };
	uint8_t key[QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE] = { 0U };
	uint8_t nonce[QSMS_NONCE_SIZE] = { 0U };
	uint8_t plain[QSMS_SYNC_CONTROL_SIZE] = { 0U };
	uint8_t payload[QSMS_SYNC_CONTROL_SIZE + QSMS_SIMPLEX_MACTAG_SIZE] = { 0U };
	uint8_t header[QSMS_HEADER_SIZE] = { 0U };
	uint8_t output[16U] = { 0U };
	uint8_t expected[16U] = { 0U };
	int sockets[2U] = { -1, -1 };
	size_t written;
	size_t pos;
	qsms_sync_result result;

	if (size < 1U || socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
	{
		return 0;
	}
	qsc_socket_server_initialize(&connection.target);
	connection.target.connection = sockets[0U];
	connection.target.connection_status = qsc_socket_state_connected;
	connection.target.socket_transport = qsc_socket_transport_stream;
	connection.exflag = qsms_flag_session_established;
	connection.receiver = (data[0U] & 1U) != 0U;
	
	key[0U] = 0x31U;
	nonce[0U] = 0x41U;
	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
	qsc_rcs_initialize(&connection.rxcpr, &kp, false);
	qsc_rcs_initialize(&peer, &kp, true);
	nonce[0U] = 0x42U;
	qsc_rcs_initialize(&connection.txcpr, &kp, true);
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	qsc_memutils_copy(expected, output, sizeof(expected));

	if (qsms_sync_initialize(&state, &connection) == false)
	{
		abort();
	}

	pos = 1U;
	for (size_t record = 0U; record < 4U && pos + sizeof(plain) <= size && state.phase != qsms_sync_terminal; ++record)
	{
		qsc_memutils_copy(plain, data + pos, sizeof(plain));
		packet.flag = QSMS_SYNC_FLAG;
		packet.pmessage = payload;
		packet.msglen = sizeof(payload);
		packet.sequence = connection.rxseq + 1U;
		qsms_packet_set_utc_time(&packet);
		qsms_packet_header_serialize(&packet, header);
		qsc_rcs_set_associated(&peer, header, sizeof(header));
		if (qsc_rcs_transform(&peer, payload, plain, sizeof(plain)) == false)
		{
			abort();
		}
		written = 99U;
		result = qsms_sync_process(&state, &packet, sizeof(payload), output, sizeof(output), &written);
		if (written != 0U || qsc_memutils_are_equal(output, expected, sizeof(output)) == false || result == qsms_sync_message)
		{
			abort();
		}
		if (result == qsms_sync_failed && (state.phase != qsms_sync_terminal || connection.exflag != qsms_flag_none ||
			qsc_memutils_zeroed(connection.rtcs, sizeof(connection.rtcs)) == false))
		{
			abort();
		}
		pos += sizeof(plain);
	}
	qsms_sync_abort(&state);
	qsc_rcs_dispose(&peer);
	
	close(sockets[0U]);
	close(sockets[1U]);
	qsc_memutils_secure_erase(key, sizeof(key));
	return 0;
}
