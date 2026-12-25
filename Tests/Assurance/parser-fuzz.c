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
#include <stdlib.h>

/*!
* \brief Fuzz the length-aware public credential decoder and fixed-size header parser.
* \param data: LibFuzzer-owned input storage of size bytes.
* \param size: Accessible input extent.
* \return: Zero; a violated oracle terminates the fuzz process.
* \note The output object must remain unchanged on credential decoding failure.
*/
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	qsms_client_verification_key credential;
	qsms_client_verification_key original;
	qsms_network_packet packet = { 0U };
	uint8_t header[QSMS_HEADER_SIZE] = { 0U };

	qsc_memutils_set_value(&credential, sizeof(credential), 0xA5U);
	qsc_memutils_copy(&original, &credential, sizeof(original));
	if (qsms_public_key_decode(&credential, (const char*)data, size) == false)
	{
		if (qsc_memutils_are_equal((const uint8_t*)&credential, (const uint8_t*)&original, sizeof(original)) == false)
		{
			abort();
		}
	}
	if (size >= sizeof(header))
	{
		qsms_packet_header_deserialize(data, &packet);
		qsms_packet_header_serialize(&packet, header);
		if (qsc_memutils_are_equal(data, header, sizeof(header)) == false)
		{
			abort();
		}
	}

	return 0;
}
