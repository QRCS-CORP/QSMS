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

/*! \file transport.h
* \brief Internal bounded single-reader frame reception.
*/
#ifndef QSMS_TRANSPORT_H
/*! Internal transport header guard. */
#define QSMS_TRANSPORT_H

#include "qsms.h"
#include "timerex.h"

/*! Maximum elapsed time in milliseconds for an in-progress frame. */
#define QSMS_FRAME_TIMEOUT 30000U

/*! \brief Receive exactly length bytes before the shared monotonic deadline.
* \param sock: Borrowed connected blocking socket, exclusive reader.
* \param output: Writable buffer of length bytes.
* \param length: Required byte count.
* \param start: Monotonic stopwatch start for the entire frame.
* \return True on complete receipt; false on timeout, EOF or I/O failure. On failure discard the frame and shut down the session.
*/
static inline bool qsms_transport_receive(const qsc_socket* sock, uint8_t* output, size_t length, uint64_t start)
{
	struct timeval timeout;
	uint64_t elapsed;
	uint64_t remaining;
	size_t count;
	size_t pos;
	bool res;

	pos = 0U;
	res = (start != 0U);

	while (res == true && pos < length)
	{
		elapsed = qsc_timerex_stopwatch_elapsed(start);

		if (elapsed >= QSMS_FRAME_TIMEOUT)
		{
			res = false;
		}
		else
		{
			remaining = QSMS_FRAME_TIMEOUT - elapsed;
			timeout.tv_sec = (long)(remaining / 1000U);
			timeout.tv_usec = (long)((remaining % 1000U) * 1000U);
			res = qsc_socket_receive_ready(sock, &timeout);

			if (res == true)
			{
				count = qsc_socket_receive(sock, output + pos, length - pos, qsc_socket_receive_flag_none);
				res = (count != 0U);
				pos += count;
			}
		}
	}

	return res && pos == length && qsc_timerex_stopwatch_elapsed(start) < QSMS_FRAME_TIMEOUT;
}

/*! \brief Wait for the first byte of an established frame, then consume its complete header.
* \param sock: Borrowed connected socket, exclusive reader.
* \param header: Writable buffer of QSMS_HEADER_SIZE bytes.
* \param start: Receives the monotonic deadline origin after the first byte.
* \return Header size on success, zero on failure. Idle sessions may wait until socket shutdown.
*/
static inline size_t qsms_transport_header(const qsc_socket* sock, uint8_t* header, uint64_t* start)
{
	size_t res;

	res = 0U;

	if (qsc_socket_receive_all(sock, header, 1U, qsc_socket_receive_flag_none) == 1U)
	{
		*start = qsc_timerex_stopwatch_start();

		if (qsms_transport_receive(sock, header + 1U, QSMS_HEADER_SIZE - 1U, *start) == true)
		{
			res = QSMS_HEADER_SIZE;
		}
	}

	return res;
}

#endif
