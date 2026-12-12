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

#include "connections.h"
#include "async.h"
#include "memutils.h"

/** \cond */
/*! \brief Singleton pool metadata, protected by the pool gate. */
typedef struct qsms_connection_set
{
	qsms_connection_state* conset; /*!< Owned connection array. */
	bool* active; /*!< Owned per-slot reservation flags. */
	size_t count; /*!< Allocated slot count. */
} qsms_connection_set;

/*! Process-wide connection pool. */
static qsms_connection_set m_connection_set;
/*! Process-lifetime pool gate. */
static volatile int32_t m_pool_gate = 0;

/*! \brief Lock the connection pool metadata. */
static void pool_lock(void)
{
	while (qsc_async_atomic_int32_compare_exchange(&m_pool_gate, 0, 1) == false)
	{
		qsc_async_thread_sleep(1U);
	}
}

/*! \brief Unlock the connection pool metadata. */
static void pool_unlock(void)
{
	qsc_async_atomic_int32_store(&m_pool_gate, 0);
}
/*! True when the pool owns initialized storage; gate-protected. */
static bool m_state_initialized;
/** \endcond */

/**
 * \brief Check if a connection in the collection is active.
 *
 * \details
 * This function checks whether the connection state at the specified index in the connection collection
 * is currently marked as active.
 *
 * \param index: The index (zero-based) in the connections collection.
 *
 * \return Returns true if the connection at the given index is active; otherwise, returns false.
 */
bool qsms_connections_active(size_t index)
{
	bool res;

	res = false;

	pool_lock();

	if (m_state_initialized == true)
	{

		if (index < m_connection_set.count)
		{
			res = m_connection_set.active[index];
		}

	}

	pool_unlock();

	return res;
}

/**
 * \brief Get the number of available (inactive) connection states in the collection.
 *
 * \details
 * This function returns the count of connection state slots in the collection that are currently available
 * for new connections.
 *
 * \return The number of available connection state items.
 */
size_t qsms_connections_available(void)
{
	size_t count;

	count = 0U;

	pool_lock();

	if (m_state_initialized == true)
	{

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				++count;
			}
		}

	}

	pool_unlock();

	return count;
}

/*! \brief Clear unused slots only; active receiver-owned state is retained. */
void qsms_connections_clear(void)
{
	pool_lock();

	if (m_state_initialized == true)
	{
		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				qsc_memutils_secure_erase(&m_connection_set.conset[i], sizeof(qsms_connection_state));
				m_connection_set.conset[i].cid = (uint32_t)i;
				m_connection_set.conset[i].target.connection = QSC_UNINITIALIZED_SOCKET;
			}
		}
	}

	pool_unlock();
}

/*! \brief Release the pool only when no receiver owns a slot. */
void qsms_connections_dispose(void)
{
	bool busy;

	pool_lock();
	busy = false;

	if (m_state_initialized == true)
	{
		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == true)
			{
				busy = true;
				break;
			}
		}

		if (busy == false)
		{
			qsc_memutils_secure_erase(m_connection_set.conset, sizeof(qsms_connection_state) * m_connection_set.count);
			qsc_memutils_alloc_free(m_connection_set.conset);
			qsc_memutils_alloc_free(m_connection_set.active);
			qsc_memutils_clear(&m_connection_set, sizeof(m_connection_set));
			m_state_initialized = false;
		}
	}

	pool_unlock();
}

/**
 * \brief Check if the connection collection is full.
 *
 * \details
 * This function checks whether the connection collection has reached its maximum capacity.
 * When the collection is full, no additional connection state objects can be added.
 *
 * \return Returns true if the collection is full; otherwise, false.
 */
bool qsms_connections_full(void)
{
	bool res;

	res = true;

	pool_lock();

	if (m_state_initialized == true)
	{

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				res = false;
				break;
			}
		}

	}

	pool_unlock();

	return res;
}

/*! \brief Locate a pool slot by connection identifier.
* \param cid: Connection identifier.
* \return Borrowed slot or NULL. Pool lookup does not extend the slot lifetime.
*/
qsms_connection_state* qsms_connections_get(uint32_t cid)
{
	qsms_connection_state* res;

	res = NULL;

	pool_lock();

	if (m_state_initialized == true)
	{

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.conset[i].cid == cid)
			{
				res = &m_connection_set.conset[i];
			}
		}

	}

	pool_unlock();

	return res;
}

/**
 * \brief Retrieve a connection state pointer by its collection index.
 *
 * \details
 * This function returns the connection state object located at the specified index in the collection.
 * If the index is out of bounds or invalid, the function returns NULL.
 *
 * \param index: The index of the connection state within the collection.
 *
 * \return Returns a pointer to the QSMS connection state, or NULL if the index is invalid.
 */
qsms_connection_state* qsms_connections_index(size_t index)
{
	qsms_connection_state* res;

	res = NULL;

	pool_lock();

	if (m_state_initialized == true)
	{

		if (index < m_connection_set.count)
		{
			res = &m_connection_set.conset[index];
		}

	}

	pool_unlock();

	return res;
}

/*! \brief Allocate a bounded pool once; rollback all partial allocations.
* \param count: Number of slots, from one through QSMS_CONNECTIONS_MAX.
* \return True on success, false on invalid size, duplicate initialization or allocation failure.
*/
bool qsms_connections_initialize(size_t count)
{
	bool res;

	res = false;
	pool_lock();

	if (m_state_initialized == false && count != 0U && count <= QSMS_CONNECTIONS_MAX && count <= SIZE_MAX / sizeof(qsms_connection_state))
	{
		m_connection_set.conset = qsc_memutils_malloc(count * sizeof(qsms_connection_state));

		if (m_connection_set.conset != NULL)
		{
			qsc_memutils_clear(m_connection_set.conset, count * sizeof(qsms_connection_state));
			m_connection_set.active = qsc_memutils_malloc(count * sizeof(bool));

			if (m_connection_set.active != NULL)
			{
				for (size_t i = 0U; i < count; ++i)
				{
					m_connection_set.conset[i].cid = (uint32_t)i;
					m_connection_set.conset[i].target.connection = QSC_UNINITIALIZED_SOCKET;
					m_connection_set.active[i] = false;
				}

				m_connection_set.count = count;
				m_state_initialized = true;
				res = true;
			}
			else
			{
				qsc_memutils_alloc_free(m_connection_set.conset);
				m_connection_set.conset = NULL;
			}
		}
	}

	pool_unlock();

	return res;
}

/**
 * \brief Get the next available connection state.
 *
 * \details
 * This function searches the connection collection for the next available (inactive) connection state
 * and returns a pointer to it. If all connection states are active, the function returns NULL.
 *
 * \return Returns a pointer to the next available QSMS connection state, or NULL if none are available.
 */
qsms_connection_state* qsms_connections_next(void)
{
	qsms_connection_state* res;

	res = NULL;

	pool_lock();

	if (m_state_initialized == true)
	{

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				res = &m_connection_set.conset[i];
				m_connection_set.active[i] = true;
				break;
			}
		}

	}

	pool_unlock();

	return res;
}

/*! \brief Reset an inactive slot; active receiver-owned slots are not changed.
* \param cid: Connection identifier.
*/
void qsms_connections_reset(uint32_t cid)
{
	pool_lock();

	if (m_state_initialized == true)
	{

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false && m_connection_set.conset[i].cid == cid)
			{
				qsc_memutils_secure_erase(&m_connection_set.conset[i], sizeof(qsms_connection_state));
				m_connection_set.conset[i].cid = (uint32_t)i;
				m_connection_set.conset[i].target.connection = QSC_UNINITIALIZED_SOCKET;
				m_connection_set.active[i] = false;
				break;
			}
		}

	}

	pool_unlock();
}

/** \brief Signals all active sockets during server shutdown without releasing worker-owned slots.
 * \note The connection pool gate synchronizes socket signalling with final closure.
 */
void qsms_connections_shutdown_active(void)
{
	pool_lock();

	if (m_state_initialized == true)
	{

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == true)
			{
				qsms_connection_state* cns;

				cns = &m_connection_set.conset[i];

				if (cns->target.connection != QSC_UNINITIALIZED_SOCKET)
				{
					(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
				}
			}
		}

	}

	pool_unlock();
}

/** \brief Closes and releases one worker-owned connection slot.
 * \param cid: [uint32_t] Original pool identifier, retained outside mutable KEX state.
 * \note Uses the same gate as qsms_connections_shutdown_active().
 */
void qsms_connections_close_reset(uint32_t cid)
{
	pool_lock();

	if (m_state_initialized == true)
	{

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == true && m_connection_set.conset[i].cid == cid)
			{
				qsms_connection_state* cns;

				cns = &m_connection_set.conset[i];
				(void)qsc_socket_close_socket(&cns->target);
				qsms_connection_state_dispose(cns);
				qsc_memutils_secure_erase(cns, sizeof(qsms_connection_state));
				cns->cid = (uint32_t)i;
				cns->target.connection = QSC_UNINITIALIZED_SOCKET;
				m_connection_set.active[i] = false;
				break;
			}
		}

	}

	pool_unlock();
}

/**
 * \brief Get the total number of connection state objects in the collection.
 *
 * \details
 * This function returns the total size of the connection collection, including both active and inactive states.
 *
 * \return Returns the total number of connection state items in the collection.
 */
size_t qsms_connections_size(void)
{
	size_t res;

	res = 0U;

	pool_lock();

	if (m_state_initialized == true)
	{
		res = m_connection_set.count;
	}

	pool_unlock();

	return res;
}
