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

#include "sha3.h"
#include "rcs.h"
#include "memutils.h"

/*!
* \brief Relational boundary summary; not a cryptographic implementation.
* \param ctx Writable Keccak state. \param rate Public rate.
* \param key Readable symbolic data. \param keylen Public key extent.
* \param name Readable public context. \param namelen Public context extent.
* \param custom Readable symbolic ratchet seed. \param custlen Public seed extent.
* \note Preserves secret dependence with a fixed-access byte map. Does not model primitive leakage.
*/
void qsc_cshake_initialize(qsc_keccak_state* ctx, qsc_keccak_rate rate, const uint8_t* key, size_t keylen,
	const uint8_t* name, size_t namelen, const uint8_t* custom, size_t custlen)
{
	uint8_t* out = (uint8_t*)ctx->state;
	(void)rate;
	(void)name;
	(void)namelen;
	for (size_t i = 0U; i < sizeof(ctx->state); ++i)
	{
		out[i] = key[i % keylen] ^ custom[i % custlen];
	}
}

/*! \brief Model fixed-access symbolic output at the primitive boundary.
* \param ctx Borrowed state. \param rate Public block length.
* \param output Writable rate*nblocks bytes. \param nblocks Public extent.
*/
void qsc_cshake_squeezeblocks(qsc_keccak_state* ctx, qsc_keccak_rate rate, uint8_t* output, size_t nblocks)
{
	const uint8_t* base = (const uint8_t*)ctx->state;
	for (size_t i = 0U; i < (size_t)rate * nblocks; ++i)
	{
		output[i] = base[i % sizeof(ctx->state)];
	}
}

/*! \brief Model a fixed-access permutation with retained symbolic data.
* \param ctx Writable symbolic state. \param rounds Public number of rounds.
*/
void qsc_keccak_permute(qsc_keccak_state* ctx, size_t rounds)
{
	ctx->state[0U] ^= rounds;
}

/*! \brief Model cipher initialization with fixed-access symbolic key and nonce.
* \param ctx Writable context. \param keyparams Readable borrowed parameters.
* \param encryption Public direction flag.
*/
void qsc_rcs_initialize(qsc_rcs_state* ctx, const qsc_rcs_keyparams* keyparams, bool encryption)
{
	((uint8_t*)ctx)[0U] = keyparams->key[0U] ^ keyparams->nonce[0U] ^ (uint8_t)encryption;
}

/*! \brief Fixed-length memory copy summary. \param output Writable buffer. \param input Readable buffer. \param length Public byte extent. */
void qsc_memutils_copy(void* output, const void* input, size_t length)
{
	uint8_t* dst = (uint8_t*)output;
	const uint8_t* src = (const uint8_t*)input;

	for (size_t i = 0U; i < length; ++i)
	{
		dst[i] = src[i];
	}
}

/*! \brief Fixed-length erasure summary. \param block Writable storage. \param length Public byte extent. */
void qsc_memutils_secure_erase(void* block, size_t length)
{
	volatile uint8_t* dst = (volatile uint8_t*)block;

	for (size_t i = 0U; i < length; ++i)
	{
		dst[i] = 0U;
	}
}
