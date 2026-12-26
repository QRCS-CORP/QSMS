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
#include "timestamp.h"
#include <assert.h>

/*! \brief Symbolic time, fixed per proof evaluation. */
static uint64_t model_time;

/*! \brief CBMC nondeterministic unsigned integers. \return Unconstrained 64-bit value. */
uint64_t nondet_u64(void);
/*! \brief CBMC nondeterministic unsigned integers. \return Unconstrained 32-bit value. */
uint32_t nondet_u32(void);
/*! \brief CBMC path constraint. \param condition Condition required on proof paths. */
void __CPROVER_assume(_Bool condition);
/*! \brief Inject the symbolic wall clock at the QSC API boundary. \return Model time. */
uint64_t qsc_timestamp_datetime_utc(void)
{
	return model_time;
}

/*! \brief Verify actual packet timestamp arithmetic and fixed-handshake header acceptance.
* \note Handshake counters are bounded to 0..3 by KEX role entry points; raw exported validator is not a general session counter.
* \return Zero if the assertions hold; CBMC reports counterexamples otherwise.
*/
int main(void)
{
	qsms_network_packet packet = { 0U };
	qsms_connection_state connection = { 0U };
	uint64_t distance;
	uint64_t prior;
	uint64_t expected;
	uint32_t length;
	bool valid;
	bool expected_valid;
	qsms_errors status;

	model_time = nondet_u64();
	packet.utctime = nondet_u64();
	distance = packet.utctime >= model_time ? packet.utctime - model_time : model_time - packet.utctime;
	expected_valid = model_time != 0U && model_time != UINT64_MAX && packet.utctime >= QSMS_PACKET_TIME_THRESHOLD &&
		packet.utctime <= UINT64_MAX - QSMS_PACKET_TIME_THRESHOLD && distance <= QSMS_PACKET_TIME_THRESHOLD;
	valid = qsms_packet_time_valid(&packet);
	assert(valid == expected_valid);

	prior = nondet_u64();
	__CPROVER_assume(prior <= 3U);
	connection.rxseq = prior;
	connection.exflag = qsms_flag_connect_request;
	expected = prior;
	packet.flag = (uint8_t)qsms_flag_connect_response;
	packet.sequence = nondet_u64();
	packet.msglen = nondet_u32();
	length = nondet_u32();
	status = qsms_header_validate(&connection, &packet, qsms_flag_connect_request,
		qsms_flag_connect_response, expected, length);
	assert((status == qsms_error_none) == (expected_valid && packet.sequence == expected && packet.msglen == length));
	assert(connection.rxseq == (status == qsms_error_none ? prior + 1U : prior));

	return 0;
}
