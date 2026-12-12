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

#ifndef QSMS_KEX_H
/*! \brief QSMS kex header inclusion guard. */
#define QSMS_KEX_H

#include "qsms.h"

/**
 * \file kex.h
 * \brief QSMS Key Exchange Functions.
 *
 * \details
 * This header declares the Simplex key exchange. The initiator authenticates the responder;
 * after establishment, both peers can send and receive protected messages. The initiator and
 * responder maintain distinct directional session cipher states.
 * Both state records are temporary, profile-sized, and must remain under exclusive caller ownership.
 * No Duplex key exchange implementation is supplied in this library.
 *
 * \note These functions and state structures are internal and are not part of the public QSMS API.
 */

/*!
* \def QSMS_KEX_TEST_ENABLED
* \brief Enable to manually test the kex
*/
//#define QSMS_KEX_TEST_ENABLED

/**
 * \struct qsms_kex_simplex_client_state
 * \brief Internal state for the Simplex key exchange (client-side).
 *
 * \details
 * This structure stores the state information for a client involved in a Simplex key exchange.
 * It includes a unique key identity, the remote party's signature verification key, the client's signing key,
 * a session token hash (of size \c QSMS_SIMPLEX_HASH_SIZE), and an expiration timestamp.
 */
typedef struct qsms_kex_simplex_client_state
{
	uint8_t keyid[QSMS_KEYID_SIZE];							/*!< The key identity string */
	uint8_t rverkey[QSMS_ASYMMETRIC_VERIFY_KEY_SIZE];		/*!< The remote asymmetric signature verification-key */
	uint8_t sigkey[QSMS_ASYMMETRIC_SIGNING_KEY_SIZE];		/*!< The asymmetric signature signing-key */
	uint8_t schash[QSMS_SIMPLEX_HASH_SIZE];				/*!< The session token hash */
	uint8_t verkey[QSMS_ASYMMETRIC_VERIFY_KEY_SIZE];		/*!< The local asymmetric signature verification-key */
	uint64_t expiration;									/*!< The expiration time, in seconds from epoch */
} qsms_kex_simplex_client_state;

/**
 * \struct qsms_kex_simplex_server_state
 * \brief Internal state for the Simplex key exchange (server-side).
 *
 * \details
 * This structure holds the server-side state for a Simplex key exchange operation.
 * It includes the key identity, a session token hash, asymmetric keys for encryption and signing,
 * the local verification key, and an expiration time indicating the validity of the session.
 */
typedef struct qsms_kex_simplex_server_state
{
	uint8_t keyid[QSMS_KEYID_SIZE];							/*!< The key identity string */
	uint8_t schash[QSMS_SIMPLEX_HASH_SIZE];				/*!< The session token hash */
	uint8_t prikey[QSMS_ASYMMETRIC_PRIVATE_KEY_SIZE];		/*!< The asymmetric cipher private key */
	uint8_t pubkey[QSMS_ASYMMETRIC_PUBLIC_KEY_SIZE];		/*!< The asymmetric cipher public key */
	uint8_t sigkey[QSMS_ASYMMETRIC_SIGNING_KEY_SIZE];		/*!< The asymmetric signature signing-key */
	uint8_t verkey[QSMS_ASYMMETRIC_VERIFY_KEY_SIZE];		/*!< The local asymmetric signature verification-key */
	uint64_t expiration;									/*!< The expiration time, in seconds from epoch */
} qsms_kex_simplex_server_state;

/**
 * \brief Execute the server-side Simplex key exchange.
 *
 * \details
 * This function handles the Simplex key exchange on the server side. It processes the client's connection
 * request, validates the provided cryptographic material, and updates the QSMS connection state with the
 * negotiated session parameters.
 *
 * \param kss A pointer to the simplex server key exchange state structure.
 * \param cns A pointer to the current QSMS connection state.
 *
 * \return Returns a value of type \c qsms_errors indicating the success or failure of the key exchange.
 *
 * \note This is an internal non-exportable API.
 */
qsms_errors qsms_kex_simplex_server_key_exchange(qsms_kex_simplex_server_state* kss, qsms_connection_state* cns);

/**
 * \brief Execute the client-side Simplex key exchange.
 *
 * \details
 * This function initiates and completes the Simplex key exchange from the client side.
 * It exchanges the necessary cryptographic keys, verifies the server's identity using the remote verification key,
 * and updates the QSMS connection state with the established session parameters.
 *
 * \param kcs A pointer to the simplex client key exchange state structure.
 * \param cns A pointer to the current QSMS connection state.
 *
 * \return Returns a value of type \c qsms_errors representing the outcome of the key exchange process.
 *
 * \note This is an internal non-exportable API.
 */
qsms_errors qsms_kex_simplex_client_key_exchange(qsms_kex_simplex_client_state* kcs, qsms_connection_state* cns);

#if defined(QSMS_KEX_TEST_ENABLED)
/**
 * \brief Run internal tests for the key exchange functions.
 *
 * \details
 * This function executes a suite of internal tests designed to validate the correct operation of the QSMS
 * key exchange mechanisms. The tests include:
 *
 * - Verifying the proper initialization and management of state structures for both Duplex and Simplex modes.
 * - Testing the cryptographic operations involved in key generation, shared secret derivation, and session token hashing.
 * - Ensuring that the key exchange functions correctly update the QSMS connection state.
 *
 * The function returns true if all internal tests pass, confirming the reliability and correctness of the key exchange implementation.
 *
 * \return Returns true if the key exchange tests succeed; otherwise, false.
 *
 * \note This is an internal non-exportable API.
 */
bool qsms_kex_test(void);
#endif

#endif
