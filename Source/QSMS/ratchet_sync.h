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

/*! \file ratchet_sync.h
* \brief Opt-in native single-owner synchronized Simplex symmetric ratchet.
* \details This private interface belongs to the distinct provisional QSMP synchronized
* wire revision. The connection, transport, packet sequence counters, and cipher state
* must have one exclusive owner; never mix legacy callback or raw packet operations.
* The socket and application context remain caller-owned. Not a stable commercial ABI.
*/
#ifndef QSMS_RATCHET_SYNC_H
/*! \brief Private Simplex ratchet synchronization inclusion guard. */
#define QSMS_RATCHET_SYNC_H

#include "qsms.h"

#if defined(QSMS_RATCHET_SYNC_INTEGRATION)
/*! \brief Authenticated distinct synchronized profile; exact QSMS_CONFIG_SIZE extent. */
#if defined(QSMS_PRIVATE_PROFILE)
/*! \brief Private Simplex synchronized profile identifier, authenticated and pinned. */
#define QSMS_SYNC_PROFILE QSMS_PRIVATE_CONFIG_STRING
#else
/*! \brief Default Simplex synchronized profile identifier. */
#define QSMS_SYNC_PROFILE "qsms2_mldsa87_mlkem1024_rcs256"
#endif
/*! \brief Provisional authenticated control packet flag. */
#define QSMS_SYNC_FLAG 0x15U
/*! \brief Exact control body format revision. */
#define QSMS_SYNC_REVISION 2U
/*! \brief Control body: revision, operation, kind, reserved, BE64 epoch. */
#define QSMS_SYNC_CONTROL_SIZE 12U
/*! \brief Per-ratchet transaction deadline in milliseconds. */
#define QSMS_SYNC_TIMEOUT 30000U

/*! \brief Simplex ratchet construction; asymmetric ratcheting is Duplex-only. */
typedef enum qsms_sync_kind
{
	qsms_sync_kind_none = 0U, /*!< No requested construction. */
	qsms_sync_kind_symmetric = 1U /*!< Existing symmetric token construction. */
} qsms_sync_kind;

/*! \brief Exclusive owner barrier phases. */
typedef enum qsms_sync_phase
{
	qsms_sync_idle = 0U, /*!< Application traffic admitted. */
	qsms_sync_wait_prepare, /*!< Responder intent sent; old outbound messages permitted. */
	qsms_sync_wait_drained, /*!< Coordinator prepare sent; old inbound messages permitted. */
	qsms_sync_wait_exchange, /*!< Responder drained; expects symmetric request. */
	qsms_sync_wait_confirm, /*!< Responder installed new keys; expects confirmation. */
	qsms_sync_wait_confirmed, /*!< Coordinator installed new keys; expects acknowledgement. */
	qsms_sync_terminal /*!< No additional operations permitted. */
} qsms_sync_phase;

/*! \brief Last local request outcome, separate from immediate operation results. */
typedef enum qsms_sync_disposition
{
	qsms_sync_no_request = 0U, /*!< No local request accepted. */
	qsms_sync_pending, /*!< Request admitted, awaiting peer confirmation. */
	qsms_sync_completed, /*!< New-key confirmation completed. */
	qsms_sync_superseded, /*!< Coordinator selection superseded local intent. */
	qsms_sync_request_failed /*!< Accepted request ended in terminal failure. */
} qsms_sync_disposition;

/*! \brief Result of one exclusive synchronized operation. */
typedef enum qsms_sync_result
{
	qsms_sync_control = 0U, /*!< Control processed or request admitted. */
	qsms_sync_message, /*!< Authenticated application traffic processed. */
	qsms_sync_busy, /*!< Admission gated; no session state mutation. */
	qsms_sync_invalid, /*!< Invalid local argument; no session state mutation. */
	qsms_sync_failed /*!< Terminal failure; socket shut down and cipher disposed. */
} qsms_sync_result;

/*! \brief Owner-only barrier state; initialized after native authenticated handshake. */
typedef struct qsms_sync_state
{
	qsms_connection_state* connection; /*!< Borrowed established session; caller retains socket ownership. */
	uint64_t epoch; /*!< Last peer-confirmed epoch, initially zero. */
	uint64_t started; /*!< Monotonic transaction start, zero when idle. */
	qsms_sync_phase phase; /*!< Current barrier phase. */
	qsms_sync_kind kind; /*!< Locally requested or coordinator-selected ratchet kind. */
	qsms_sync_disposition disposition; /*!< Last locally accepted request outcome. */
	bool intent_seen; /*!< Coordinator has accepted crossing intent for this transaction. */
} qsms_sync_state;

/*! \brief Initialize a synchronized barrier on an authenticated revision connection.
* \param state: Writable previously unused exclusive owner state.
* \param connection: Borrowed established native state; owner retains lifetime.
* \return True when established and expected revision; false without ownership transfer.
*/
bool qsms_sync_initialize(qsms_sync_state* state, qsms_connection_state* connection);

/*! \brief Poll transaction and session validity, enforcing a bounded ratchet deadline.
* \param state: Exclusive initialized state.
* \return True while session is operational; false after terminal disposal.
*/
bool qsms_sync_poll(qsms_sync_state* state);

/*! \brief Terminally abort an owner session; does not close the borrowed socket descriptor.
* \param state: Initialized exclusive state; repeated calls are safe.
*/
void qsms_sync_abort(qsms_sync_state* state);

/*! \brief Admit a local symmetric rekey request; peer confirmation is asynchronous.
* \param state: Initialized exclusive state.
* \param kind: Must be qsms_sync_kind_symmetric.
* \return Control for admitted request, busy/invalid without mutation, or terminal failed.
*/
qsms_sync_result qsms_sync_request(qsms_sync_state* state, qsms_sync_kind kind);

/*! \brief Send authenticated application bytes before the local traffic drain boundary.
* \param state: Initialized exclusive state.
* \param message: Readable non-overlapping binary plaintext.
* \param length: Nonzero byte length, at most QSMS_MESSAGE_MAX minus tag.
* \param frame: Writable scratch frame, disjoint from message.
* \param capacity: Actual scratch frame capacity.
* \return Message on full send; busy/invalid before mutation; failed on terminal error.
*/
qsms_sync_result qsms_sync_send(qsms_sync_state* state, const uint8_t* message, size_t length, uint8_t* frame, size_t capacity);

/*! \brief Process one complete, outer-header-decoded frame in TCP arrival order.
* \param state: Initialized exclusive state.
* \param packet: Borrowed decoded header with accessible payload.
* \param payload_length: Actual complete payload extent, matching packet msglen.
* \param output: Writable plaintext buffer for application records, otherwise unused.
* \param capacity: Actual plaintext buffer capacity.
* \param written: Receives authenticated plaintext length or zero.
* \return Message, control, invalid before mutation on undersized plaintext buffer, or terminal failure.
*/
qsms_sync_result qsms_sync_process(qsms_sync_state* state, const qsms_network_packet* packet, size_t payload_length, uint8_t* output, size_t capacity, size_t* written);

/*! \brief Exclusive session-owner callback for inbound application data and periodic ticks.
* \param state: Borrowed synchronized owner state; use only sync_send and sync_request.
* \param context: Caller-owned context valid until run returns.
* \param message: Borrowed authenticated binary bytes, NULL for a tick.
* \param length: Byte count; zero for a tick.
* \return True to continue; false requests cooperative termination.
* \warning No concurrent or reentrant access, raw packet/socket I/O, or retained session pointers.
*/
typedef bool (*qsms_sync_owner_callback)(qsms_sync_state* state, void* context, const uint8_t* message, size_t length);

/*! \brief Run an exclusive nonblocking synchronized owner on a connected, authenticated session.
* \param connection: Borrowed established session; caller closes socket after return.
* \param callback: Owner callback invoked for messages and ticks; false stops.
* \param context: Caller-owned context valid during run.
* \param interval: Automatic symmetric rekey interval in ms; zero disables scheduling.
* \param kind: Symmetric when scheduling enabled, otherwise none or symmetric.
* \return Native status; after admission cipher state is invalidated and socket shut down.
*/
qsms_errors qsms_sync_run(qsms_connection_state* connection, qsms_sync_owner_callback callback, void* context, uint64_t interval, qsms_sync_kind kind);

/*! \brief Authenticate a borrowed connected socket as Simplex initiator, then run owner.
* \param socket: Borrowed connected TCP descriptor; caller must close after return.
* \param peer: Borrowed pinned responder verification credential with matching profile and expiry.
* \param callback: Exclusive owner callback; not retained.
* \param context: Caller-owned callback context.
* \param interval: Automatic symmetric ratchet interval in milliseconds, zero disables.
* \param kind: Symmetric when enabled.
* \return Native status; validation failures leave socket unchanged.
*/
qsms_errors qsms_sync_initiate(qsc_socket* socket, const qsms_client_verification_key* peer, qsms_sync_owner_callback callback, void* context, uint64_t interval, qsms_sync_kind kind);

/*! \brief Authenticate a borrowed connected socket as Simplex responder, then run owner.
* \param socket: Borrowed connected TCP descriptor; caller must close after return.
* \param identity: Borrowed server signing credential with matching profile and expiry.
* \param callback: Exclusive owner callback; not retained.
* \param context: Caller-owned callback context.
* \param interval: Automatic symmetric ratchet interval in milliseconds, zero disables.
* \param kind: Symmetric when enabled.
* \return Native status; validation failures leave socket unchanged.
*/
qsms_errors qsms_sync_respond(qsc_socket* socket, const qsms_server_signature_key* identity, qsms_sync_owner_callback callback, void* context, uint64_t interval, qsms_sync_kind kind);

/*! \brief Run a synchronized multi-client Simplex server on an existing listening TCP socket.
* \param source: Borrowed bound/listening socket, caller-owned and closed after return.
* \param identity: Borrowed responder signing credential, retained until all workers join.
* \param callback: Per-client exclusive owner callback; may run simultaneously across clients.
* \param context: Shared borrowed application context; caller must synchronize concurrent access.
* \param interval: Per-client automatic symmetric rekey interval in ms; zero disables.
* \return Native status; all accepted worker sessions have completed before return.
*/
qsms_errors qsms_sync_server_run(qsc_socket* source, const qsms_server_signature_key* identity,
	qsms_sync_owner_callback callback, void* context, uint64_t interval);

#endif
#endif
