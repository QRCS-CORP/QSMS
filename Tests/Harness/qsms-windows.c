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
#include "kex.h"
#include "ratchet_sync.h"
#include <stdio.h>
#include <stdlib.h>

/*! \brief Run native, in-memory authenticated key exchange.
* \return True when the configured exchange passes.
*/
static bool qsms_windows_kex_test(void)
{
    return qsms_kex_test();
}

/*! \brief Test verification credential encoding and decoding.
* \return True when native serialization is correct.
*/
static bool qsms_windows_credential_test(void)
{
    return qsms_certificate_encoding_test();
}

/*! \brief Verify invalid synchronized-owner arguments cannot admit a session.
* \return True when all invalid inputs are rejected.
*/
static bool qsms_windows_sync_validation_test(void)
{
#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
    qsms_sync_state state = { 0U };
    bool res;

    res = qsms_sync_initialize(NULL, NULL) == false;
    res = res && qsms_sync_initialize(&state, NULL) == false;
    res = res && qsms_sync_request(NULL, qsms_sync_kind_symmetric) == qsms_sync_invalid;
    res = res && qsms_sync_request(&state, qsms_sync_kind_symmetric) == qsms_sync_invalid;
    return res;
#else
    return true;
#endif
}

/*! \brief Run the named native Windows regression tests sequentially.
* \return EXIT_SUCCESS only when all tests succeed.
*/
int main(void)
{
    unsigned pass;
    unsigned fail;

    pass = 0U;
    fail = 0U;
    printf("QSMS Windows native: %s\n", QSMS_CONFIG_STRING);

    if (qsms_windows_kex_test() == true)
    {
        puts("[PASS] native authenticated key exchange");
        pass += 1U;
    }
    else
    {
        puts("[FAIL] native authenticated key exchange");
        fail += 1U;
    }

    if (qsms_windows_credential_test() == true)
    {
        puts("[PASS] verification credential encode/decode");
        pass += 1U;
    }
    else
    {
        puts("[FAIL] verification credential encode/decode");
        fail += 1U;
    }

    if (qsms_windows_sync_validation_test() == true)
    {
        puts("[PASS] synchronized-owner invalid input rejection");
        pass += 1U;
    }
    else
    {
        puts("[FAIL] synchronized-owner invalid input rejection");
        fail += 1U;
    }

    printf("Summary: %u PASS / %u FAIL\n", pass, fail);
    return fail == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
}
