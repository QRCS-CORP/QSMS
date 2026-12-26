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

/*! \brief Include actual protocol translation unit to measure its private composition unchanged. */
#include "client.c"
/*! \brief Instantiate dudect's implementation in the measurement translation unit. */
#define DUDECT_IMPLEMENTATION
#include "dudect.h"

/*! \brief Class 0 fixed, class 1 randomized token and ratchet seed; role fixed per process.
* \param config Dudect batch configuration.
* \param input_data Writable array of number_measurements*chunk_size bytes.
* \param classes Writable class labels.
*/
void prepare_inputs(dudect_config_t* config, uint8_t* input_data, uint8_t* classes)
{
	randombytes(input_data, config->number_measurements * config->chunk_size);
	for (size_t i = 0U; i < config->number_measurements; ++i)
	{
		classes[i] = randombit();
		if (classes[i] == 0U)
		{
			qsc_memutils_clear(input_data + i * config->chunk_size, config->chunk_size);
		}
	}
}

/*! \brief Measure actual fixed-size symmetric ratchet with secret token and seed.
* \param data Accessible QSMS_RTOK_SIZE + QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE bytes.
* \return Dummy value to prevent unused result; state is synthetic and erased.
*/
uint8_t do_one_computation(uint8_t* data)
{
	qsms_connection_state connection = { 0U };
	uint8_t result;

#if defined(QSMP_TIMING_RESPONDER)
	connection.receiver = true;
#endif
	qsc_memutils_copy(connection.rtcs, data + QSMS_RTOK_SIZE, sizeof(connection.rtcs));
	symmetric_ratchet(&connection, data, QSMS_RTOK_SIZE);
	result = connection.rtcs[0U];
	qsc_rcs_dispose(&connection.txcpr);
	qsc_rcs_dispose(&connection.rxcpr);
	qsc_memutils_secure_erase(connection.rtcs, sizeof(connection.rtcs));
	return result;
}

/*! \brief Execute twenty 100k-sample batches (minimum one million retained samples per trial evaluated from log).
* \return Failure on detector-reported leakage; otherwise success pending statistical transcript review.
*/
int main(void)
{
	dudect_ctx_t ctx;
	dudect_config_t conf = { .chunk_size = QSMS_RTOK_SIZE + QSMS_SIMPLEX_SYMMETRIC_KEY_SIZE, .number_measurements = 100000U };
	dudect_state_t state = DUDECT_NO_LEAKAGE_EVIDENCE_YET;

	dudect_init(&ctx, &conf);
	for (size_t i = 0U; i < 20U && state != DUDECT_LEAKAGE_FOUND; ++i)
	{
		state = dudect_main(&ctx);
	}
	printf("QSMP raw retained samples: %.0f\n", ctx.ttest_ctxs[0U]->n[0U] + ctx.ttest_ctxs[0U]->n[1U]);
	dudect_free(&ctx);
	return state == DUDECT_NO_LEAKAGE_EVIDENCE_YET ? 0 : 1;
}
