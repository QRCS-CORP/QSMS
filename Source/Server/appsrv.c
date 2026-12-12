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


/* 2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:  All information contained herein is, and remains
 * the property of Quantum Resistant Cryptographic Solutions Incorporated.
 * The intellectual and technical concepts contained
 * herein are proprietary to Quantum Resistant Cryptographic Solutions Incorporated
 * and its suppliers and may be covered by U.S. and Foreign Patents,
 * patents in process, and are protected by trade secret or copyright law.
 * Dissemination of this information or reproduction of this material
 * is strictly forbidden unless prior written permission is obtained
 * from Quantum Resistant Cryptographic Solutions Incorporated.
 *
 * Written by John G. Underhill
 * Contact: develop@qrcscorp.ca
 */

#include "appsrv.h"
#include "server.h"
#include "acp.h"
#include "async.h"
#include "consoleutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "ipinfo.h"
#include "netutils.h"
#include "socketbase.h"
#include "socketserver.h"
#include "stringutils.h"

static void server_print_prompt(void)
{
	qsc_consoleutils_print_safe("server> ");
}

static void server_print_message(const char* message)
{
	size_t slen;

	if (message != NULL)
	{
		slen = qsc_stringutils_string_size(message);

		if (slen != 0U)
		{
			server_print_prompt();
			qsc_consoleutils_print_line(message);
		}
		else
		{
			qsc_consoleutils_print_line("");
			server_print_prompt();
		}
	}
}

static void server_print_error(qsms_errors error)
{
	const char* msg;

	msg = qsms_error_to_string(error);

	if (msg != NULL)
	{
		server_print_message(msg);
	}
}

static void server_print_banner(void)
{
	qsc_consoleutils_print_line("QSMS: Server Example Project");
	qsc_consoleutils_print_line("Quantum Secure Messaging Protocol simplex-mode server.");
	qsc_consoleutils_print_line("Release:   v1.4.0.0b (A4)");
	qsc_consoleutils_print_line("Date:      May 27, 2026");
	qsc_consoleutils_print_line("Contact:   contact@qrcscorp.ca");
	qsc_consoleutils_print_line("");
}

static bool server_get_storage_path(char* fpath, size_t pathlen)
{
	bool res;

#if defined(QSC_SYSTEM_OS_WINDOWS)
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_app_data, fpath);
#else
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_documents, fpath);
#endif
	qsc_folderutils_append_delimiter(fpath);
	qsc_stringutils_concat_strings(fpath, pathlen, QSMS_APP_PATH);
	res = qsc_folderutils_directory_exists(fpath);

	if (res == false)
	{
		res = qsc_folderutils_create_directory(fpath);
	}

	return res;
}

static bool server_prikey_exists(void)
{
	char fpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	bool res;

	res = server_get_storage_path(fpath, sizeof(fpath));

	if (res == true)
	{
		qsc_folderutils_append_delimiter(fpath);
		qsc_stringutils_concat_strings(fpath, sizeof(fpath), QSMS_PRIKEY_NAME);
		res = qsc_fileutils_exists(fpath);
	}

	return res;
}

#if defined(QSMS_FUTURE_EXTENSION)
static bool server_pubkey_exists(char fpath[QSC_SYSTEM_MAX_PATH], size_t pathlen)
{
	bool res;

	qsc_folderutils_get_directory(qsc_folderutils_directories_user_documents, fpath);
	qsc_folderutils_append_delimiter(fpath);
	qsc_stringutils_concat_strings(fpath, pathlen, QSMS_APP_PATH);
	res = qsc_folderutils_directory_exists(fpath);

	if (res == true)
	{
		qsc_folderutils_append_delimiter(fpath);
		qsc_stringutils_concat_strings(fpath, pathlen, QSMS_PUBKEY_NAME);

		res = qsc_fileutils_exists(fpath);
	}

	return res;
}

static void server_certificate_print(const qsms_client_verification_key* pubk)
{
	assert(pubk != NULL);

	char* penk;
	size_t elen;
	size_t slen;

	elen = qsms_public_key_encoding_size();
	penk = qsc_memutils_malloc(elen);

	if (penk != NULL)
	{
		slen = qsms_public_key_encode(penk, elen, pubk);

		if (slen == elen)
		{
			qsc_consoleutils_print_safe(penk);
			qsc_consoleutils_print_line("");
		}

		qsc_memutils_alloc_free(penk);
	}
}
#endif

static bool server_key_dialogue(qsms_server_signature_key* prik, qsms_client_verification_key* pubk, uint8_t keyid[QSMS_KEYID_SIZE])
{
	uint8_t spri[QSMS_SIGNATURE_KEY_SERIALIZED_SIZE] = { 0U };
	char dir[QSC_SYSTEM_MAX_PATH] = { 0 };
	char fpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	bool res;

	if (server_prikey_exists() == true)
	{
		res = server_get_storage_path(dir, sizeof(dir));

		if (res == true)
		{
			qsc_stringutils_copy_string(fpath, sizeof(fpath), dir);
			qsc_folderutils_append_delimiter(fpath);
			qsc_stringutils_concat_strings(fpath, sizeof(fpath), QSMS_PRIKEY_NAME);
			res = qsc_fileutils_copy_file_to_stream(fpath, (char*)spri, sizeof(spri));

			if (res == true)
			{
				qsms_signature_key_deserialize(prik, spri);
				qsc_memutils_copy(keyid, prik->keyid, QSMS_KEYID_SIZE);
				qsc_memutils_copy(pubk->config, prik->config, QSMS_CONFIG_SIZE);
				qsc_memutils_copy(pubk->keyid, prik->keyid, QSMS_KEYID_SIZE);
				qsc_memutils_copy(pubk->verkey, prik->verkey, QSMS_ASYMMETRIC_VERIFY_KEY_SIZE);
				pubk->expiration = prik->expiration;
				qsc_consoleutils_print_line("server> The private-key has been loaded.");
			}
			else
			{
				qsc_consoleutils_print_line("server> Could not load the key-pair, aborting startup.");
			}
		}
		else
		{
			qsc_consoleutils_print_line("server> Could not load the key-pair, aborting startup.");
		}
	}
	else
	{
		res = server_get_storage_path(dir, sizeof(dir));

		if (res == true)
		{
			qsc_stringutils_copy_string(fpath, sizeof(fpath), dir);
			qsc_folderutils_append_delimiter(fpath);
			qsc_stringutils_concat_strings(fpath, sizeof(fpath), QSMS_PUBKEY_NAME);

			qsc_consoleutils_print_line("server> The private-key was not detected, generating a new private/public keypair...");
			res = qsc_acp_generate(keyid, QSMS_KEYID_SIZE);

			if (res == true)
			{
				char* spub;
				size_t elen;

				qsms_generate_keypair(pubk, prik, keyid);

				elen = qsms_public_key_encoding_size();
				spub = qsc_memutils_malloc(elen);

				if (spub != NULL)
				{
					qsc_memutils_clear(spub, elen);
					res = (qsms_public_key_encode(spub, elen, pubk) != 0U);
					if (res == true)
					{
						res = qsc_fileutils_copy_stream_to_file(fpath, spub, elen);
					}
					qsc_memutils_alloc_free(spub);
				}
				else
				{
					res = false;
				}

				if (res == true)
				{
					qsc_consoleutils_print_safe("server> The publickey has been saved to ");
					qsc_consoleutils_print_line(fpath);
					qsc_consoleutils_print_line("server> Distribute the public-key to intended clients.");
					qsc_consoleutils_print_line("server> ");

					qsc_stringutils_clear_string(fpath);
					qsc_stringutils_copy_string(fpath, sizeof(fpath), dir);
					qsc_folderutils_append_delimiter(fpath);
					qsc_stringutils_concat_strings(fpath, sizeof(fpath), QSMS_PRIKEY_NAME);
					qsms_signature_key_serialize(spri, prik);
					qsc_fileutils_copy_stream_to_file(fpath, (char*)spri, sizeof(spri));
				}
				else
				{
					qsc_consoleutils_print_line("server> Could not load the key-pair, aborting startup.");
				}
			}
			else
			{
				qsc_consoleutils_print_line("server> Could not create the key-pair, aborting startup.");
			}
		}
	}

	return res;
}

static void server_send_echo(qsms_connection_state* cns, const char* message, size_t msglen)
{
	/* This function can be modified to send data to a remote host.*/

	char mstr[QSMS_CONNECTION_MTU] = "ECHO: ";
	char rstr[QSMS_CONNECTION_MTU] = "RCVD #";
	uint8_t pmsg[QSMS_CONNECTION_MTU] = { 0U };
	qsms_network_packet pkt = { 0 };
	qsc_mutex mtx;
	size_t mlen;

	if (msglen > 0)
	{
		mlen = qsc_stringutils_string_size(rstr);
		qsc_stringutils_int_to_string((int)cns->target.connection, rstr + mlen, sizeof(rstr) - mlen);
		qsc_stringutils_concat_strings(rstr, sizeof(rstr), ": ");
		qsc_stringutils_concat_strings(rstr, sizeof(rstr), message);

		mtx = qsc_async_mutex_lock_ex();
		server_print_message(rstr);
		qsc_async_mutex_unlock_ex(mtx);

		mlen = qsc_stringutils_concat_strings(mstr, sizeof(mstr), message);
		pkt.pmessage = pmsg;
		if (qsms_packet_encrypt(cns, &pkt, (uint8_t*)mstr, mlen) == qsms_error_none)
		{
			mlen = qsms_packet_to_stream(&pkt, (uint8_t*)mstr);

			if (qsc_socket_send_all(&cns->target, (const uint8_t*)mstr, mlen, qsc_socket_send_flag_none) != mlen)
			{
				(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
			}
		}
	}
}

static void server_disconnect_callback(qsms_connection_state* cns)
{
	qsc_mutex mtx;

	mtx = qsc_async_mutex_lock_ex();
	server_print_prompt();
	qsc_consoleutils_print_safe("The server has disconnected from host: ");
	qsc_consoleutils_print_line((const char*)cns->target.address);
	qsc_async_mutex_unlock_ex(mtx);
}

static void server_receive_callback(qsms_connection_state* cns, const uint8_t* message, size_t msglen)
{
	/* Envelope data in an application header, in a request->response model.
	   Parse that header here, process requests from the client, and transmit the response. */

	server_send_echo(cns, (const char*)message, msglen);
}

int main(void)
{
	qsms_server_signature_key prik = { 0 };
	qsms_client_verification_key verk = { 0 };
	qsc_socket source = { 0 };
	uint8_t kid[QSMS_KEYID_SIZE] = { 0U };
	qsms_errors qerr;

#if defined(QSMS_DEBUG_MODE)
	qsms_certificate_encoding_test();
#endif

	server_print_banner();

	if (server_key_dialogue(&prik, &verk, kid) == true)
	{
		server_print_message("Waiting for a connection...");
		qerr = qsms_server_start_ipv4(&source, &prik, &server_receive_callback, &server_disconnect_callback);

		if (qerr != qsms_error_none)
		{
			server_print_error(qerr);
			server_print_message("The network key-exchange failed, the application will exit.");
		}

		qsms_server_quit();
	}
	else
	{
		server_print_message("The signature key-pair could not be created, the application will exit.");
	}

	server_print_message("Press any key to close...");
	qsc_consoleutils_get_wait();

	return 0;
}
