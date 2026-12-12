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

#include "logger.h"
#include "async.h"
#include "consoleutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "memutils.h"
#include "stringutils.h"
#include "timestamp.h"

/*! Logger path protected by the process-wide gate. */
static char m_log_path[QSC_SYSTEM_MAX_PATH] = { 0 };
/*! Process-lifetime logger gate; never destroyed while another caller can enter. */
static volatile int32_t m_log_gate = 0;

/*! \brief Acquire the process-wide logger gate. */
static void logger_lock(void)
{
	while (qsc_async_atomic_int32_compare_exchange(&m_log_gate, 0, 1) == false)
	{
		qsc_async_thread_sleep(1U);
	}
}

/*! \brief Release the process-wide logger gate. */
static void logger_unlock(void)
{
	qsc_async_atomic_int32_store(&m_log_gate, 0);
}

/*! \brief Resolve the default log path while holding the logger gate.
* \param path: Writable path buffer.
* \param pathlen: Buffer capacity in bytes.
*/
static void logger_default_path(char* path, size_t pathlen)
{
	bool res;

	if (path != NULL && pathlen != 0U)
	{
#if defined(QSC_SYSTEM_OS_WINDOWS)
		qsc_folderutils_get_directory(qsc_folderutils_directories_user_app_data, path);
#else
		qsc_folderutils_get_directory(qsc_folderutils_directories_user_documents, path);
#endif
		if (path[0U] == '\0')
		{
			return;
		}

		qsc_folderutils_append_delimiter(path);
		qsc_stringutils_concat_strings(path, pathlen, QSMS_LOGGER_PATH);
		res = qsc_folderutils_directory_exists(path);

		if (res == false)
		{
			res = qsc_folderutils_create_directory(path);
		}

		if (res == true)
		{
			qsc_folderutils_append_delimiter(path);
			qsc_stringutils_concat_strings(path, pathlen, QSMS_LOGGER_FILE);
		}
		else
		{
			qsc_memutils_clear(path, pathlen);
		}
	}
}

/*! \brief Check file existence while holding the gate. \return True if a configured file exists. */
static bool logger_exists_locked(void)
{
	return m_log_path[0U] != '\0' && qsc_fileutils_valid_path(m_log_path) == true && qsc_fileutils_exists(m_log_path) == true;
}

/*! \brief Reset a configured log file while holding the gate. */
static void logger_reset_locked(void)
{
	char dtm[QSC_TIMESTAMP_STRING_SIZE] = { 0 };
	char msg[QSMS_LOGGING_MESSAGE_MAX] = "Created: ";
	size_t mlen;

	if (m_log_path[0U] != '\0' && qsc_fileutils_valid_path(m_log_path) == true)
	{
		if (logger_exists_locked() == true)
		{
			qsc_fileutils_erase(m_log_path);
		}
		else
		{
			qsc_fileutils_create(m_log_path);
		}

		qsc_fileutils_write_line(m_log_path, QSMS_LOGGER_HEAD, sizeof(QSMS_LOGGER_HEAD) - 1U);
		qsc_timestamp_current_datetime(dtm);
		mlen = qsc_stringutils_concat_strings(msg, sizeof(msg), dtm);
		qsc_fileutils_write_line(m_log_path, msg, mlen);
	}
}

/*! \brief Disable the process-wide logger; concurrent operations are serialized. */
void qsms_logger_dispose(void)
{
	logger_lock();
	qsc_memutils_clear(m_log_path, sizeof(m_log_path));
	logger_unlock();
}

/*! \brief Configure the process-wide logger. NULL retains an existing path or selects the default.
* \param path: Optional NUL-terminated path; copied, not retained. Concurrent operations are serialized.
*/
void qsms_logger_initialize(const char* path)
{
	size_t plen;

	logger_lock();

	if (path != NULL || m_log_path[0U] == '\0')
	{
		qsc_memutils_clear(m_log_path, sizeof(m_log_path));

		if (path != NULL)
		{
			plen = qsc_stringutils_string_size(path);

			if (plen < sizeof(m_log_path) && qsc_fileutils_valid_path(path) == true)
			{
				qsc_memutils_copy(m_log_path, path, plen);
			}
		}
		else
		{
			logger_default_path(m_log_path, sizeof(m_log_path));
		}

		if (logger_exists_locked() == false)
		{
			logger_reset_locked();
		}
	}

	logger_unlock();
}

/*! \brief Test the configured log file. \return True when it exists. */
bool qsms_logger_exists(void)
{
	bool res;

	logger_lock();
	res = logger_exists_locked();
	logger_unlock();

	return res;
}

/*! \brief Print the log while serializing file access. */
void qsms_logger_print(void)
{
	char buf[QSMS_LOGGING_MESSAGE_MAX + 1U] = { 0 };
	int64_t rlen;
	size_t lctr;
	size_t mlen;

	lctr = 0U;
	mlen = 0U;

	logger_lock();

	if (logger_exists_locked() == true)
	{
		do
		{
			rlen = qsc_fileutils_read_line(m_log_path, buf, sizeof(buf) - 1U, lctr);
			++lctr;

			if (rlen > 0)
			{
				mlen = (size_t)rlen;
				qsc_consoleutils_print_line(buf);
				qsc_memutils_clear(buf, mlen);
			}
			else
			{
				mlen = 0U;
			}
		} while (mlen > 0U);
	}
	logger_unlock();
}

/*! \brief Read the configured log.
* \param output: Writable buffer.
* \param otplen: Buffer capacity in bytes.
*/
void qsms_logger_read(char* output, size_t otplen)
{
	QSMS_ASSERT(output != NULL);

	logger_lock();

	if (output != NULL)
	{
		if (logger_exists_locked() == true)
		{
			qsc_fileutils_safe_read(m_log_path, 0U, output, otplen);
		}
	}
	logger_unlock();
}

/*! \brief Reset the configured log file, serialized with other operations. */
void qsms_logger_reset(void)
{
	logger_lock();
	logger_reset_locked();
	logger_unlock();
}

/*! \brief Query file size. \return Size in bytes, or zero if unavailable. */
size_t qsms_logger_size(void)
{
	size_t res;

	res = 0U;

	logger_lock();

	if (logger_exists_locked() == true)
	{
		res = qsc_fileutils_get_size(m_log_path);
	}

	logger_unlock();

	return res;
}

/*! \brief Append a diagnostic message.
* \param message: NUL-terminated diagnostic text; no ownership transfer.
* \return True on successful write; false when disabled or on failure.
*/
bool qsms_logger_write(const char* message)
{
	QSMS_ASSERT(message != NULL);

	char buf[QSMS_LOGGING_MESSAGE_MAX + QSC_TIMESTAMP_STRING_SIZE + 4U] = { 0 };
	char dlm[4U] = " : ";
	size_t blen;
	size_t mlen;
	bool res;

	res = false;

	logger_lock();

	if (message != NULL)
	{
		res = logger_exists_locked();
		mlen = qsc_stringutils_string_size(message);

		if (res == true && mlen <= QSMS_LOGGING_MESSAGE_MAX && mlen > 0U)
		{
			qsc_timestamp_current_datetime(buf);
			qsc_stringutils_concat_strings(buf, sizeof(buf), dlm);
			blen = qsc_stringutils_concat_strings(buf, sizeof(buf), message);
			res = qsc_fileutils_write_line(m_log_path, buf, blen);
		}
	}

	logger_unlock();

	return res;
}
