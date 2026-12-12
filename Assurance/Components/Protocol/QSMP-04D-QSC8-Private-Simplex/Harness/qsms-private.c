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

#define main qsms04b_existing_test_main
#include "qsms-sync.c"
#undef main
#include "kex.h"

/*! \brief Verify the exact private credential length, round trip, and guard bytes.
* \return True when the serialized secret preserves every field and both guards.
*/
static bool qsms04d_private_serialization(void)
{
	qsms_client_verification_key pub = { 0U };
	qsms_server_signature_key prv = { 0U };
	qsms_server_signature_key restored = { 0U };
	uint8_t keyid[QSMS_KEYID_SIZE] = { 0x73U };
	uint8_t data[QSMS_SIGNATURE_KEY_SERIALIZED_SIZE + 2U] = { 0U };
	bool res;

	data[0U] = 0xA5U;
	data[sizeof(data) - 1U] = 0x5AU;
	qsms_generate_keypair(&pub, &prv, keyid);
	qsms_signature_key_serialize(data + 1U, &prv);
	qsms_signature_key_deserialize(&restored, data + 1U);
	res = prv.expiration != 0U && restored.expiration == prv.expiration && data[0U] == 0xA5U && data[sizeof(data) - 1U] == 0x5AU &&
		qsc_intutils_verify(prv.config, restored.config, sizeof(prv.config)) == 0 && qsc_intutils_verify(prv.keyid, restored.keyid, sizeof(prv.keyid)) == 0 &&
		qsc_intutils_verify(prv.verkey, restored.verkey, sizeof(prv.verkey)) == 0 && qsc_intutils_verify(prv.sigkey, restored.sigkey, sizeof(prv.sigkey)) == 0;

	if (res == false)
	{
		fprintf(stderr, "[FAIL] serialized private credential fields or guard bytes differ\n");
	}

	qsc_memutils_secure_erase(&prv, sizeof(prv));
	qsc_memutils_secure_erase(&restored, sizeof(restored));
	qsc_memutils_secure_erase(data, sizeof(data));

	return res;
}

/*! \brief Execute six named private Simplex qualification checks sequentially.
* \return EXIT_SUCCESS only when all native checks pass.
*/
int main(void)
{
	unsigned pass = 0U;
	unsigned fail = 0U;
	printf("QSMSE-04D private qualification: %s\n", QSMS_CONFIG_STRING);
	printf("KEM secret=%u pk=%u sk=%u ct=%u signature=%u\n", (unsigned)QSMS_SECRET_SIZE,
		(unsigned)QSMS_ASYMMETRIC_PUBLIC_KEY_SIZE, (unsigned)QSMS_ASYMMETRIC_PRIVATE_KEY_SIZE,
		(unsigned)QSMS_ASYMMETRIC_CIPHER_TEXT_SIZE, (unsigned)QSMS_ASYMMETRIC_SIGNATURE_SIZE);
	fflush(stdout);

	if (qsms_kex_test() == true)
	{
		puts("[PASS] native in-memory KEX, native-length KEM shared secret");
		pass++;
	}
	else
	{
		puts("[FAIL] native in-memory KEX / KEM secret");
		fail++;
	}
	if (qsms_certificate_encoding_test() == true)
	{
		puts("[PASS] encoded public verification key");
		pass++;
	}
	else
	{
		puts("[FAIL] encoded public verification key");
		fail++;
	}
	if (qsms04d_private_serialization() == true)
	{
		puts("[PASS] exact-size guarded private credential roundtrip");
		pass++;
	}
	else
	{
		puts("[FAIL] private credential serialization / canary bounds");
		fail++;
	}
	fflush(stdout);
	if (qsms_sync_test_tcp_ipv4() == true)
	{
		puts("[PASS] authenticated IPv4 TCP handshake, binary exchange and confirmed symmetric rekey");
		pass++;
	}
	else
	{
		puts("[FAIL] IPv4 handshake / synchronized symmetric rekey");
		fail++;
	}
	fflush(stdout);
	if (qsms_sync_test_tcp_ipv6() == true)
	{
		puts("[PASS] authenticated IPv6 TCP handshake, binary exchange and confirmed symmetric rekey");
		pass++;
	}
	else
	{
		puts("[FAIL] IPv6 handshake / synchronized symmetric rekey");
		fail++;
	}
	printf("Summary: %u PASS / %u FAIL\n", pass, fail);
	return fail == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
}
