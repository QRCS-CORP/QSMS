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

/*! \file private_profile.h
* \brief Explicit compile-time Simplex KEM/signature profiles.
* \details Select one QSMS_PRIVATE_PROFILE value in every translation unit.
* The selector is independent of QSC global parameter selection. These provisional
* synchronized profiles are shared by public and SDK builds, while selector
* macro names are retained for source compatibility.
*/
#ifndef QSMS_PRIVATE_PROFILE_H
/*! \brief Private profile header inclusion guard. */
#define QSMS_PRIVATE_PROFILE_H

/*! \def QSMS_PRIVATE_PROFILE
* \brief Build-supplied selector for one of the named extended profiles.
* \warning Requires the synchronized native owner; no legacy fallback.
*/
#if !defined(QSMS_PRIVATE_PROFILE) || !defined(QSMS_RATCHET_SYNC_INTEGRATION) || defined(QSMS_RATCHET_SYNC_EXPERIMENTAL)
#	error "Private Simplex profiles require the integrated ratchet owner."
#endif

/*! \brief Select frodo640 with dilithium44. */
#define QSMS_PRIVATE_FRODO640_DILITHIUM44 1U
/*! \brief Select frodo640 with sphincsplus_shake128s. */
#define QSMS_PRIVATE_FRODO640_SPHINCS128S 2U
/*! \brief Select frodo976 with dilithium65. */
#define QSMS_PRIVATE_FRODO976_DILITHIUM65 3U
/*! \brief Select frodo976 with sphincsplus_shake192s. */
#define QSMS_PRIVATE_FRODO976_SPHINCS192S 4U
/*! \brief Select frodo1344 with dilithium87. */
#define QSMS_PRIVATE_FRODO1344_DILITHIUM87 5U
/*! \brief Select frodo1344 with sphincsplus_shake256s. */
#define QSMS_PRIVATE_FRODO1344_SPHINCS256S 6U
/*! \brief Select hqc1 with dilithium44. */
#define QSMS_PRIVATE_HQC1_DILITHIUM44 7U
/*! \brief Select hqc1 with sphincsplus_shake128s. */
#define QSMS_PRIVATE_HQC1_SPHINCS128S 8U
/*! \brief Select hqc3 with dilithium65. */
#define QSMS_PRIVATE_HQC3_DILITHIUM65 9U
/*! \brief Select hqc3 with sphincsplus_shake192s. */
#define QSMS_PRIVATE_HQC3_SPHINCS192S 10U
/*! \brief Select hqc5 with dilithium87. */
#define QSMS_PRIVATE_HQC5_DILITHIUM87 11U
/*! \brief Select hqc5 with sphincsplus_shake256s. */
#define QSMS_PRIVATE_HQC5_SPHINCS256S 12U

#include "dilithium.h"
#include "sphincsplus.h"
#include "frodo_multi.h"
#include "hqc_multi.h"

#if QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO640_DILITHIUM44 || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO640_SPHINCS128S
/*! \brief Generate the selected KEM key pair. */
#	define qsms_cipher_generate_keypair qsc_frodo640_generate_keypair
/*! \brief Decapsulate a native-length KEM shared secret. */
#	define qsms_cipher_decapsulate qsc_frodo640_decapsulate
/*! \brief Encapsulate a native-length KEM shared secret. */
#	define qsms_cipher_encapsulate qsc_frodo640_encapsulate
/*! \brief Selected KEM ciphertext extent in bytes. */
#	define QSMS_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_FRODO640_CIPHERTEXT_SIZE
/*! \brief Selected KEM private key extent in bytes. */
#	define QSMS_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_FRODO640_PRIVATEKEY_SIZE
/*! \brief Selected KEM public key extent in bytes. */
#	define QSMS_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_FRODO640_PUBLICKEY_SIZE
/*! \brief Native KEM shared-secret extent in bytes. */
#	define QSMS_SECRET_SIZE QSC_FRODO640_SHAREDSECRET_SIZE
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO976_DILITHIUM65 || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO976_SPHINCS192S
/*! \brief Generate the selected KEM key pair. */
#	define qsms_cipher_generate_keypair qsc_frodo976_generate_keypair
/*! \brief Decapsulate a native-length KEM shared secret. */
#	define qsms_cipher_decapsulate qsc_frodo976_decapsulate
/*! \brief Encapsulate a native-length KEM shared secret. */
#	define qsms_cipher_encapsulate qsc_frodo976_encapsulate
/*! \brief Selected KEM ciphertext extent in bytes. */
#	define QSMS_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_FRODO976_CIPHERTEXT_SIZE
/*! \brief Selected KEM private key extent in bytes. */
#	define QSMS_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_FRODO976_PRIVATEKEY_SIZE
/*! \brief Selected KEM public key extent in bytes. */
#	define QSMS_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_FRODO976_PUBLICKEY_SIZE
/*! \brief Native KEM shared-secret extent in bytes. */
#	define QSMS_SECRET_SIZE QSC_FRODO976_SHAREDSECRET_SIZE
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO1344_DILITHIUM87 || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO1344_SPHINCS256S
/*! \brief Generate the selected KEM key pair. */
#	define qsms_cipher_generate_keypair qsc_frodo1344_generate_keypair
/*! \brief Decapsulate a native-length KEM shared secret. */
#	define qsms_cipher_decapsulate qsc_frodo1344_decapsulate
/*! \brief Encapsulate a native-length KEM shared secret. */
#	define qsms_cipher_encapsulate qsc_frodo1344_encapsulate
/*! \brief Selected KEM ciphertext extent in bytes. */
#	define QSMS_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_FRODO1344_CIPHERTEXT_SIZE
/*! \brief Selected KEM private key extent in bytes. */
#	define QSMS_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_FRODO1344_PRIVATEKEY_SIZE
/*! \brief Selected KEM public key extent in bytes. */
#	define QSMS_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_FRODO1344_PUBLICKEY_SIZE
/*! \brief Native KEM shared-secret extent in bytes. */
#	define QSMS_SECRET_SIZE QSC_FRODO1344_SHAREDSECRET_SIZE
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC1_DILITHIUM44 || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC1_SPHINCS128S
/*! \brief Generate the selected KEM key pair. */
#	define qsms_cipher_generate_keypair qsc_hqc1_generate_keypair
/*! \brief Decapsulate a native-length KEM shared secret. */
#	define qsms_cipher_decapsulate qsc_hqc1_decapsulate
/*! \brief Encapsulate a native-length KEM shared secret. */
#	define qsms_cipher_encapsulate qsc_hqc1_encapsulate
/*! \brief Selected KEM ciphertext extent in bytes. */
#	define QSMS_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_HQC1_CIPHERTEXT_SIZE
/*! \brief Selected KEM private key extent in bytes. */
#	define QSMS_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_HQC_PRIVATEKEY_SEED_SIZE
/*! \brief Selected KEM public key extent in bytes. */
#	define QSMS_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_HQC1_PUBLICKEY_SIZE
/*! \brief Native KEM shared-secret extent in bytes. */
#	define QSMS_SECRET_SIZE QSC_HQC_SHAREDSECRET_BYTES
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC3_DILITHIUM65 || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC3_SPHINCS192S
/*! \brief Generate the selected KEM key pair. */
#	define qsms_cipher_generate_keypair qsc_hqc3_generate_keypair
/*! \brief Decapsulate a native-length KEM shared secret. */
#	define qsms_cipher_decapsulate qsc_hqc3_decapsulate
/*! \brief Encapsulate a native-length KEM shared secret. */
#	define qsms_cipher_encapsulate qsc_hqc3_encapsulate
/*! \brief Selected KEM ciphertext extent in bytes. */
#	define QSMS_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_HQC3_CIPHERTEXT_SIZE
/*! \brief Selected KEM private key extent in bytes. */
#	define QSMS_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_HQC_PRIVATEKEY_SEED_SIZE
/*! \brief Selected KEM public key extent in bytes. */
#	define QSMS_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_HQC3_PUBLICKEY_SIZE
/*! \brief Native KEM shared-secret extent in bytes. */
#	define QSMS_SECRET_SIZE QSC_HQC_SHAREDSECRET_BYTES
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC5_DILITHIUM87 || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC5_SPHINCS256S
/*! \brief Generate the selected KEM key pair. */
#	define qsms_cipher_generate_keypair qsc_hqc5_generate_keypair
/*! \brief Decapsulate a native-length KEM shared secret. */
#	define qsms_cipher_decapsulate qsc_hqc5_decapsulate
/*! \brief Encapsulate a native-length KEM shared secret. */
#	define qsms_cipher_encapsulate qsc_hqc5_encapsulate
/*! \brief Selected KEM ciphertext extent in bytes. */
#	define QSMS_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_HQC5_CIPHERTEXT_SIZE
/*! \brief Selected KEM private key extent in bytes. */
#	define QSMS_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_HQC_PRIVATEKEY_SEED_SIZE
/*! \brief Selected KEM public key extent in bytes. */
#	define QSMS_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_HQC5_PUBLICKEY_SIZE
/*! \brief Native KEM shared-secret extent in bytes. */
#	define QSMS_SECRET_SIZE QSC_HQC_SHAREDSECRET_BYTES
#else
#	error "Unsupported private QSMS profile."
#endif

#if QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO640_DILITHIUM44 || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC1_DILITHIUM44
/*! \brief Generate the selected signature key pair. */
#	define qsms_signature_generate_keypair qsc_dilithium44_generate_keypair
/*! \brief Create an attached signature and message. */
#	define qsms_signature_sign qsc_dilithium44_sign
/*! \brief Verify the attached signature and recover the message. */
#	define qsms_signature_verify qsc_dilithium44_verify
/*! \brief Selected signing key extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNING_KEY_SIZE QSC_DILITHIUM44_PRIVATEKEY_SIZE
/*! \brief Selected verification key extent in bytes. */
#	define QSMS_ASYMMETRIC_VERIFY_KEY_SIZE QSC_DILITHIUM44_PUBLICKEY_SIZE
/*! \brief Selected signature extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNATURE_SIZE QSC_DILITHIUM44_SIGNATURE_SIZE
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO640_SPHINCS128S || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC1_SPHINCS128S
/*! \brief Generate the selected signature key pair. */
#	define qsms_signature_generate_keypair qsc_sphincsplus_shake128s_generate_keypair
/*! \brief Create an attached signature and message. */
#	define qsms_signature_sign qsc_sphincsplus_shake128s_sign
/*! \brief Verify the attached signature and recover the message. */
#	define qsms_signature_verify qsc_sphincsplus_shake128s_verify
/*! \brief Selected signing key extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNING_KEY_SIZE QSC_SPHINCSPLUS_SHAKE128S_PRIVATEKEY_SIZE
/*! \brief Selected verification key extent in bytes. */
#	define QSMS_ASYMMETRIC_VERIFY_KEY_SIZE QSC_SPHINCSPLUS_SHAKE128S_PUBLICKEY_SIZE
/*! \brief Selected signature extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNATURE_SIZE QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO976_DILITHIUM65 || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC3_DILITHIUM65
/*! \brief Generate the selected signature key pair. */
#	define qsms_signature_generate_keypair qsc_dilithium65_generate_keypair
/*! \brief Create an attached signature and message. */
#	define qsms_signature_sign qsc_dilithium65_sign
/*! \brief Verify the attached signature and recover the message. */
#	define qsms_signature_verify qsc_dilithium65_verify
/*! \brief Selected signing key extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNING_KEY_SIZE QSC_DILITHIUM65_PRIVATEKEY_SIZE
/*! \brief Selected verification key extent in bytes. */
#	define QSMS_ASYMMETRIC_VERIFY_KEY_SIZE QSC_DILITHIUM65_PUBLICKEY_SIZE
/*! \brief Selected signature extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNATURE_SIZE QSC_DILITHIUM65_SIGNATURE_SIZE
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO976_SPHINCS192S || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC3_SPHINCS192S
/*! \brief Generate the selected signature key pair. */
#	define qsms_signature_generate_keypair qsc_sphincsplus_shake192s_generate_keypair
/*! \brief Create an attached signature and message. */
#	define qsms_signature_sign qsc_sphincsplus_shake192s_sign
/*! \brief Verify the attached signature and recover the message. */
#	define qsms_signature_verify qsc_sphincsplus_shake192s_verify
/*! \brief Selected signing key extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNING_KEY_SIZE QSC_SPHINCSPLUS_SHAKE192S_PRIVATEKEY_SIZE
/*! \brief Selected verification key extent in bytes. */
#	define QSMS_ASYMMETRIC_VERIFY_KEY_SIZE QSC_SPHINCSPLUS_SHAKE192S_PUBLICKEY_SIZE
/*! \brief Selected signature extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNATURE_SIZE QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO1344_DILITHIUM87 || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC5_DILITHIUM87
/*! \brief Generate the selected signature key pair. */
#	define qsms_signature_generate_keypair qsc_dilithium87_generate_keypair
/*! \brief Create an attached signature and message. */
#	define qsms_signature_sign qsc_dilithium87_sign
/*! \brief Verify the attached signature and recover the message. */
#	define qsms_signature_verify qsc_dilithium87_verify
/*! \brief Selected signing key extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNING_KEY_SIZE QSC_DILITHIUM87_PRIVATEKEY_SIZE
/*! \brief Selected verification key extent in bytes. */
#	define QSMS_ASYMMETRIC_VERIFY_KEY_SIZE QSC_DILITHIUM87_PUBLICKEY_SIZE
/*! \brief Selected signature extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNATURE_SIZE QSC_DILITHIUM87_SIGNATURE_SIZE
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO1344_SPHINCS256S || QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC5_SPHINCS256S
/*! \brief Generate the selected signature key pair. */
#	define qsms_signature_generate_keypair qsc_sphincsplus_shake256s_generate_keypair
/*! \brief Create an attached signature and message. */
#	define qsms_signature_sign qsc_sphincsplus_shake256s_sign
/*! \brief Verify the attached signature and recover the message. */
#	define qsms_signature_verify qsc_sphincsplus_shake256s_verify
/*! \brief Selected signing key extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNING_KEY_SIZE QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE
/*! \brief Selected verification key extent in bytes. */
#	define QSMS_ASYMMETRIC_VERIFY_KEY_SIZE QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE
/*! \brief Selected signature extent in bytes. */
#	define QSMS_ASYMMETRIC_SIGNATURE_SIZE QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE
#else
#	error "Unsupported private QSMS signature profile."
#endif

#if QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO640_DILITHIUM44
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_mldsa44_frodo640_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO640_SPHINCS128S
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_slh128s_frodo640_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO976_DILITHIUM65
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_mldsa65_frodo976_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO976_SPHINCS192S
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_slh192s_frodo976_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO1344_DILITHIUM87
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_mldsa87_frodo1344_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_FRODO1344_SPHINCS256S
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_slh256s_frodo1344_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC1_DILITHIUM44
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_mldsa44_hqc1_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC1_SPHINCS128S
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_slh128s_hqc1_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC3_DILITHIUM65
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_mldsa65_hqc3_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC3_SPHINCS192S
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_slh192s_hqc3_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC5_DILITHIUM87
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_mldsa87_hqc5_rcs256"
#elif QSMS_PRIVATE_PROFILE == QSMS_PRIVATE_HQC5_SPHINCS256S
/*! \brief Distinct provisional synchronized wire profile identifier. */
#	define QSMS_PRIVATE_CONFIG_STRING "qsms2_slh256s_hqc5_rcs256"
#else
#	error "Unsupported private QSMS wire profile."
#endif

#endif
