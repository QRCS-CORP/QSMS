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

/*! \brief Include unmodified production translation unit for its static rekey composition. */
#include "client.c"

/*! \brief Secret token region for relational analysis (symbol size is retained). */
volatile uint8_t qsmp_probe_token[QSMS_RTOK_SIZE] = { 0U };
/*! \brief Secret ratchet seed for relational analysis. */
volatile uint8_t qsmp_probe_seed[QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE] = { 0U };
/*! \brief Volatile diagnostic sink to retain the rekey result in the optimized binary. */
volatile uint8_t qsmp_probe_sink;

/*! \brief Explicit end of the relational analysis path.
* \param result Derived test-only accumulator; value is not treated as observable.
*/
__attribute__((noinline, noipa)) void qsmp_probe_finish(uint8_t result)
{
	qsmp_probe_sink = result;
}

/*! \brief Entry to actual production symmetric ratchet for fixed role and symbolic input.
* \return Zero; BINSEC stops at qsmp_probe_finish, not libc exit.
*/
int main(void)
{
	qsms_connection_state connection = { 0U };
	uint8_t token[QSMS_RTOK_SIZE] = { 0U };

#if defined(QSMP_BINARY_RESPONDER)
	connection.receiver = true;
#endif
	for (size_t i = 0U; i < sizeof(token); ++i)
	{
		token[i] = qsmp_probe_token[i];
	}
	for (size_t i = 0U; i < sizeof(connection.rtcs); ++i)
	{
		connection.rtcs[i] = qsmp_probe_seed[i];
	}

	symmetric_ratchet(&connection, token, sizeof(token));
	qsmp_probe_finish(connection.rtcs[0U] ^ ((uint8_t*)&connection.rxcpr)[0U] ^ ((uint8_t*)&connection.txcpr)[0U]);
	return 0;
}
