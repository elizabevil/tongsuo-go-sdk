// Copyright (C) 2017. See AUTHORS.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <string.h>

#include <openssl/conf.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/engine.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

#include "_cgo_export.h"

/*
 * Functions defined in other .c files
 */
extern int go_init_locks();
extern void go_thread_locking_callback(int, int, const char*, int);
extern unsigned long go_thread_id_callback();
static int go_write_bio_puts(BIO *b, const char *str) {
	return go_write_bio_write(b, (char*)str, (int)strlen(str));
}

const EVP_MD *X_EVP_sm3() {
	return EVP_sm3();
}

const int X_ED25519_SUPPORT = 1;
int X_EVP_PKEY_ED25519 = EVP_PKEY_ED25519;

int X_EVP_Digest(const void *data, size_t count,
		unsigned char *md, unsigned int *size,
		const EVP_MD *type, ENGINE *impl){
	return EVP_Digest(data, count, md, size, type, impl);
}

int X_EVP_DigestSignInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
		const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey)
{
	return EVP_DigestSignInit(ctx, pctx, type, e, pkey);
}

int X_EVP_DigestSignUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt)
{
	return EVP_DigestSignUpdate(ctx, d, cnt);
}

int X_EVP_DigestSignFinal(EVP_MD_CTX *ctx, unsigned char *sig, size_t *siglen)
{
	return EVP_DigestSignFinal(ctx, sig, siglen);
}

int X_EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sigret,
		size_t *siglen, const unsigned char *tbs, size_t tbslen) {
	return EVP_DigestSign(ctx, sigret, siglen, tbs, tbslen);
}


int X_EVP_DigestVerifyInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
		const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey)
{
	return EVP_DigestVerifyInit(ctx, pctx, type, e, pkey);
}

int X_EVP_DigestVerifyUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt)
{
	return EVP_DigestVerifyUpdate(ctx, d, cnt);
}

int X_EVP_DigestVerifyFinal(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen)
{
	return EVP_DigestVerifyFinal(ctx, sig, siglen);
}

int X_EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sigret,
		size_t siglen, const unsigned char *tbs, size_t tbslen){
	return EVP_DigestVerify(ctx, sigret, siglen, tbs, tbslen);
}

void X_BIO_set_data(BIO* bio, void* data) {
	BIO_set_data(bio, data);
}

void* X_BIO_get_data(BIO* bio) {
	return BIO_get_data(bio);
}

long X_BIO_get_mem_data(BIO *b, char **pp) {
    return BIO_get_mem_data(b, pp);
}

EVP_MD_CTX* X_EVP_MD_CTX_new() {
	return EVP_MD_CTX_new();
}

int X_EVP_MD_CTX_copy_ex(EVP_MD_CTX *out, const EVP_MD_CTX *in) {
	return EVP_MD_CTX_copy_ex(out, in);
}

void X_EVP_MD_CTX_free(EVP_MD_CTX* ctx) {
	EVP_MD_CTX_free(ctx);
}

static int x_bio_create(BIO *b) {
	BIO_set_shutdown(b, 1);
	BIO_set_init(b, 1);
	BIO_set_data(b, NULL);
	BIO_clear_flags(b, ~0);
	return 1;
}

static int x_bio_free(BIO *b) {
	return 1;
}

static BIO_METHOD *writeBioMethod;
static BIO_METHOD *readBioMethod;

BIO_METHOD* BIO_s_readBio() { return readBioMethod; }
BIO_METHOD* BIO_s_writeBio() { return writeBioMethod; }

int x_bio_init_methods() {
	writeBioMethod = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "Go Write BIO");
	if (!writeBioMethod) {
		return 1;
	}
	if (1 != BIO_meth_set_write(writeBioMethod,
				(int (*)(BIO *, const char *, int))go_write_bio_write)) {
		return 2;
	}
	if (1 != BIO_meth_set_puts(writeBioMethod, go_write_bio_puts)) {
		return 3;
	}
	if (1 != BIO_meth_set_ctrl(writeBioMethod, go_write_bio_ctrl)) {
		return 4;
	}
	if (1 != BIO_meth_set_create(writeBioMethod, x_bio_create)) {
		return 5;
	}
	if (1 != BIO_meth_set_destroy(writeBioMethod, x_bio_free)) {
		return 6;
	}

	readBioMethod = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "Go Read BIO");
	if (!readBioMethod) {
		return 7;
	}
	if (1 != BIO_meth_set_read(readBioMethod, go_read_bio_read)) {
		return 8;
	}
	if (1 != BIO_meth_set_ctrl(readBioMethod, go_read_bio_ctrl)) {
		return 9;
	}
	if (1 != BIO_meth_set_create(readBioMethod, x_bio_create)) {
		return 10;
	}
	if (1 != BIO_meth_set_destroy(readBioMethod, x_bio_free)) {
		return 11;
	}

	return 0;
}

const EVP_MD *X_EVP_dss() {
	return NULL;
}

const EVP_MD *X_EVP_dss1() {
	return NULL;
}

const EVP_MD *X_EVP_sha() {
	return NULL;
}

int X_EVP_CIPHER_CTX_encrypting(const EVP_CIPHER_CTX *ctx) {
	return EVP_CIPHER_CTX_encrypting(ctx);
}

const ASN1_TIME *X_X509_get0_notBefore(const X509 *x) {
	return X509_get0_notBefore(x);
}

const ASN1_TIME *X_X509_get0_notAfter(const X509 *x) {
	return X509_get0_notAfter(x);
}

HMAC_CTX *X_HMAC_CTX_new(void) {
	return HMAC_CTX_new();
}

void X_HMAC_CTX_free(HMAC_CTX *ctx) {
	HMAC_CTX_free(ctx);
}

int X_PEM_write_bio_PrivateKey_traditional(BIO *bio, EVP_PKEY *key, const EVP_CIPHER *enc, unsigned char *kstr, int klen, pem_password_cb *cb, void *u) {
	return PEM_write_bio_PrivateKey_traditional(bio, key, enc, kstr, klen, cb, u);
}

int X_tscrypto_init() {
	int rc = 0;

	OPENSSL_config(NULL);
	ENGINE_load_builtin_engines();
	// SSL_load_error_strings();
	// SSL_library_init();
	OpenSSL_add_all_algorithms();
	//
	// Set up OPENSSL thread safety callbacks.
	rc = go_init_locks();
	if (rc != 0) {
		return rc;
	}
	CRYPTO_set_locking_callback(go_thread_locking_callback);
	CRYPTO_set_id_callback(go_thread_id_callback);

	rc = x_bio_init_methods();
	if (rc != 0) {
		return rc;
	}

	return 0;
}

void * X_OPENSSL_malloc(size_t size) {
	return OPENSSL_malloc(size);
}

void X_OPENSSL_free(void *ref) {
	OPENSSL_free(ref);
}

int X_BIO_get_flags(BIO *b) {
	return BIO_get_flags(b);
}

void X_BIO_set_flags(BIO *b, int flags) {
	return BIO_set_flags(b, flags);
}

void X_BIO_clear_flags(BIO *b, int flags) {
	BIO_clear_flags(b, flags);
}

int X_BIO_read(BIO *b, void *buf, int len) {
	return BIO_read(b, buf, len);
}

int X_BIO_write(BIO *b, const void *buf, int len) {
	return BIO_write(b, buf, len);
}

BIO *X_BIO_new_write_bio() {
	return BIO_new(BIO_s_writeBio());
}

BIO *X_BIO_new_read_bio() {
	return BIO_new(BIO_s_readBio());
}

int X_BN_num_bytes(const BIGNUM *a)
{
	return BN_num_bytes(a);
}

const EVP_MD *X_EVP_get_digestbyname(const char *name) {
	return EVP_get_digestbyname(name);
}

const EVP_MD *X_EVP_md_null() {
	return EVP_md_null();
}

const EVP_MD *X_EVP_md5() {
	return EVP_md5();
}

#ifndef TONGSUO_VERSION_NUMBER
const EVP_MD *X_EVP_md4() {
	return EVP_md4();
}

const EVP_MD *X_EVP_ripemd160() {
	return EVP_ripemd160();
}
#endif

const EVP_MD *X_EVP_sha224() {
	return EVP_sha224();
}

const EVP_MD *X_EVP_sha1() {
	return EVP_sha1();
}

const EVP_MD *X_EVP_sha256() {
	return EVP_sha256();
}

const EVP_MD *X_EVP_sha384() {
	return EVP_sha384();
}

const EVP_MD *X_EVP_sha512() {
	return EVP_sha512();
}

int X_EVP_MD_size(const EVP_MD *md) {
	return EVP_MD_size(md);
}

int X_EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl) {
	return EVP_DigestInit_ex(ctx, type, impl);
}

int X_EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt) {
	return EVP_DigestUpdate(ctx, d, cnt);
}

int X_EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s) {
	return EVP_DigestFinal_ex(ctx, md, s);
}

EVP_PKEY *X_EVP_PKEY_new(void) {
	return EVP_PKEY_new();
}

void X_EVP_PKEY_free(EVP_PKEY *pkey) {
	EVP_PKEY_free(pkey);
}

int X_EVP_PKEY_size(EVP_PKEY *pkey) {
	return EVP_PKEY_size(pkey);
}

struct rsa_st *X_EVP_PKEY_get1_RSA(EVP_PKEY *pkey) {
	return EVP_PKEY_get1_RSA(pkey);
}

int X_EVP_PKEY_set1_RSA(EVP_PKEY *pkey, struct rsa_st *key) {
	return EVP_PKEY_set1_RSA(pkey, key);
}

int X_EVP_PKEY_assign_charp(EVP_PKEY *pkey, int type, char *key) {
	return EVP_PKEY_assign(pkey, type, key);
}

int X_EVP_CIPHER_block_size(EVP_CIPHER *c) {
    return EVP_CIPHER_block_size(c);
}

int X_EVP_CIPHER_key_length(EVP_CIPHER *c) {
    return EVP_CIPHER_key_length(c);
}

int X_EVP_CIPHER_iv_length(EVP_CIPHER *c) {
    return EVP_CIPHER_iv_length(c);
}

int X_EVP_CIPHER_nid(EVP_CIPHER *c) {
    return EVP_CIPHER_nid(c);
}

int X_EVP_CIPHER_CTX_block_size(EVP_CIPHER_CTX *ctx) {
    return EVP_CIPHER_CTX_block_size(ctx);
}

int X_EVP_CIPHER_CTX_key_length(EVP_CIPHER_CTX *ctx) {
    return EVP_CIPHER_CTX_key_length(ctx);
}

int X_EVP_CIPHER_CTX_iv_length(EVP_CIPHER_CTX *ctx) {
    return EVP_CIPHER_CTX_iv_length(ctx);
}

void X_EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX *ctx, int padding) {
    //openssl always returns 1 for set_padding
    //hence return value is not checked
    EVP_CIPHER_CTX_set_padding(ctx, padding);
}

const EVP_CIPHER *X_EVP_CIPHER_CTX_cipher(EVP_CIPHER_CTX *ctx) {
    return EVP_CIPHER_CTX_cipher(ctx);
}

int X_EVP_PKEY_CTX_set_ec_paramgen_curve_nid(EVP_PKEY_CTX *ctx, int nid) {
	return EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, nid);
}

int X_EVP_PKEY_CTX_set1_id(EVP_PKEY_CTX *ctx, void *id, int id_len)
{
	return EVP_PKEY_CTX_set1_id(ctx, id, id_len);
}

int X_EVP_PKEY_is_sm2(EVP_PKEY *pkey)
{
	return EVP_PKEY_is_sm2(pkey);
}

size_t X_HMAC_size(const HMAC_CTX *e) {
	return HMAC_size(e);
}

int X_HMAC_Init_ex(HMAC_CTX *ctx, const void *key, int len, const EVP_MD *md, ENGINE *impl) {
	return HMAC_Init_ex(ctx, key, len, md, impl);
}

int X_HMAC_Update(HMAC_CTX *ctx, const unsigned char *data, size_t len) {
	return HMAC_Update(ctx, data, len);
}

int X_HMAC_Final(HMAC_CTX *ctx, unsigned char *md, unsigned int *len) {
	return HMAC_Final(ctx, md, len);
}

long X_X509_get_version(const X509 *x) {
	return X509_get_version(x);
}

int X_X509_set_version(X509 *x, long version) {
	return X509_set_version(x, version);
}

ECDSA_SIG *X_d2i_ECDSA_SIG(ECDSA_SIG **psig, const unsigned char **ppin, long len)
{
	return d2i_ECDSA_SIG(psig, ppin, len);
}

/* 3.x: generate an SM2 key through the provider-native interface (type
   EVP_PKEY_SM2, usable by X509_sign) */
EVP_PKEY *X_EVP_PKEY_Q_keygen_sm2(void) {
	return EVP_PKEY_Q_keygen(NULL, NULL, "SM2");
}

/* 3.x: the low-level SM4 API is gone; one ECB block through EVP, no padding */
int X_sm4_ecb_crypt(int enc, const unsigned char *key,
                    const unsigned char *in, unsigned char *out) {
	EVP_CIPHER_CTX *ctx = NULL;
	int outl = 0;
	int ret = 0;

	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL) {
		return 0;
	}
	if (EVP_CipherInit_ex(ctx, EVP_sm4_ecb(), NULL, key, NULL, enc) != 1) {
		goto end;
	}
	if (EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) {
		goto end;
	}
	if (EVP_CipherUpdate(ctx, out, &outl, in, 16) != 1) {
		goto end;
	}
	ret = (outl == 16) ? 1 : 0;

end:
	EVP_CIPHER_CTX_free(ctx);
	return ret;
}

/* ---- error formatting (inside the same C call) ---- */
static void X_format_errors(char *out, size_t n) {
	size_t used = 0;
	unsigned long e;

	if (out == NULL || n == 0)
		return;
	out[0] = '\0';

	while ((e = ERR_get_error()) != 0) {
		const char *lib = ERR_lib_error_string(e);
		const char *fn = ERR_func_error_string(e);
		const char *reason = ERR_reason_error_string(e);
		int w = snprintf(out + used, n - used, "%s%s:%s:%s",
		                 used ? "\n" : "",
		                 lib ? lib : "", fn ? fn : "", reason ? reason : "");
		if (w < 0)
			break;
		/* snprintf returns the length it would have written; on truncation it
		 * must not be added, or n - used wraps around */
		if ((size_t)w >= n - used) {
			used = n - 1;
			break;
		}
		used += (size_t)w;
	}
}

EVP_PKEY *X_PEM_read_bio_PrivateKey_e(BIO *bio, EVP_PKEY **a,
                                      pem_password_cb *cb, void *u,
                                      char *err, size_t errlen) {
	EVP_PKEY *k;

	if (err != NULL && errlen > 0)
		err[0] = '\0';
	ERR_clear_error();
	k = PEM_read_bio_PrivateKey(bio, a, cb, u);
	if (k == NULL)
		X_format_errors(err, errlen);
	return k;
}

int X_EVP_PKEY_keygen_e(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey,
                        char *err, size_t errlen) {
	int r;

	if (err != NULL && errlen > 0)
		err[0] = '\0';
	ERR_clear_error();
	r = EVP_PKEY_keygen(ctx, ppkey);
	if (r != 1)
		X_format_errors(err, errlen);
	return r;
}

int X_X509_sign_e(X509 *x, EVP_PKEY *pkey, const EVP_MD *md,
                  char *err, size_t errlen) {
	int r;

	if (err != NULL && errlen > 0)
		err[0] = '\0';
	ERR_clear_error();
	r = X509_sign(x, pkey, md);
	if (r <= 0)
		X_format_errors(err, errlen);
	return r;
}

X509 *X_PEM_read_bio_X509_e(BIO *bio, X509 **x, pem_password_cb *cb, void *u,
                            char *err, size_t errlen) {
	X509 *c;

	if (err != NULL && errlen > 0)
		err[0] = '\0';
	ERR_clear_error();
	c = PEM_read_bio_X509(bio, x, cb, u);
	if (c == NULL)
		X_format_errors(err, errlen);
	return c;
}

/* The OpenSSL error queue is per OS thread, and cgo threads are shared by
 * goroutines, so leftovers from earlier calls on the same thread are cleared
 * before each wrapped call. */
#define X_ERR_INIT(err, errlen) do { \
	if ((err) != NULL && (errlen) > 0) { \
		(err)[0] = '\0'; \
		ERR_clear_error(); \
	} \
} while (0)
#define X_ERR_ON(cond, err, errlen) do { if (cond) X_format_errors((err), (errlen)); } while (0)

int X_EVP_EncryptInit_ex_e(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher,
                           ENGINE *impl, const unsigned char *key,
                           const unsigned char *iv, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_EncryptInit_ex(ctx, cipher, impl, key, iv);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_DecryptInit_ex_e(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher,
                           ENGINE *impl, const unsigned char *key,
                           const unsigned char *iv, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DecryptInit_ex(ctx, cipher, impl, key, iv);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_EncryptUpdate_e(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                          const unsigned char *in, int inl,
                          char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_EncryptUpdate(ctx, out, outl, in, inl);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_DecryptUpdate_e(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                          const unsigned char *in, int inl,
                          char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DecryptUpdate(ctx, out, outl, in, inl);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_EncryptFinal_ex_e(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                            char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_EncryptFinal_ex(ctx, out, outl);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_DecryptFinal_ex_e(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                            char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DecryptFinal_ex(ctx, out, outl);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_PKEY_derive_init_e(EVP_PKEY_CTX *ctx, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_derive_init(ctx);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_PKEY_derive_set_peer_e(EVP_PKEY_CTX *ctx, EVP_PKEY *peer,
                                 char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_derive_set_peer(ctx, peer);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_PKEY_derive_e(EVP_PKEY_CTX *ctx, unsigned char *key, size_t *keylen,
                        char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_derive(ctx, key, keylen);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_SSL_do_handshake_e(SSL *ssl, int *out_errcode, int *out_errno,
                         char *err, size_t errlen) {
	int rv;

	if (err != NULL && errlen > 0)
		err[0] = '\0';
	if (out_errcode != NULL)
		*out_errcode = 0;
	if (out_errno != NULL)
		*out_errno = 0;

	/* SSL_get_error requires an empty error queue before the call; cgo OS
	 * threads are shared by goroutines, so errors left by other calls are
	 * cleared first. */
	ERR_clear_error();
	rv = SSL_do_handshake(ssl);
	if (rv <= 0) {
		/* SSL_get_error reads the error queue, so it must run before the text
		 * is taken */
		if (out_errcode != NULL)
			*out_errcode = SSL_get_error(ssl, rv);
		if (out_errno != NULL)
			*out_errno = errno;
		X_format_errors(err, errlen);
	}
	return rv;
}

int X_SSL_read_e(SSL *ssl, void *buf, int num, int *out_errcode,
                 int *out_errno, char *err, size_t errlen) {
	int rv;

	if (err != NULL && errlen > 0)
		err[0] = '\0';
	if (out_errcode != NULL)
		*out_errcode = 0;
	if (out_errno != NULL)
		*out_errno = 0;

	ERR_clear_error();
	rv = SSL_read(ssl, buf, num);
	if (rv <= 0) {
		if (out_errcode != NULL)
			*out_errcode = SSL_get_error(ssl, rv);
		if (out_errno != NULL)
			*out_errno = errno;
		X_format_errors(err, errlen);
	}
	return rv;
}

int X_SSL_write_e(SSL *ssl, const void *buf, int num, int *out_errcode,
                  int *out_errno, char *err, size_t errlen) {
	int rv;

	if (err != NULL && errlen > 0)
		err[0] = '\0';
	if (out_errcode != NULL)
		*out_errcode = 0;
	if (out_errno != NULL)
		*out_errno = 0;

	ERR_clear_error();
	rv = SSL_write(ssl, buf, num);
	if (rv <= 0) {
		if (out_errcode != NULL)
			*out_errcode = SSL_get_error(ssl, rv);
		if (out_errno != NULL)
			*out_errno = errno;
		X_format_errors(err, errlen);
	}
	return rv;
}

int X_HMAC_Init_ex_e(HMAC_CTX *ctx, const void *key, int key_len,
                     const EVP_MD *md, ENGINE *impl, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = HMAC_Init_ex(ctx, key, key_len, md, impl);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_HMAC_Update_e(HMAC_CTX *ctx, const unsigned char *data, size_t len,
                    char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = HMAC_Update(ctx, data, len);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_HMAC_Final_e(HMAC_CTX *ctx, unsigned char *md, unsigned int *len,
                   char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = HMAC_Final(ctx, md, len);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

#define X_SSL_CTX_WRAP(NAME, CALL) \
int NAME(SSL_CTX *ctx, X509 *x, char *err, size_t errlen) { \
	int r; \
	X_ERR_INIT(err, errlen); \
	r = CALL(ctx, x); \
	X_ERR_ON(r != 1, err, errlen); \
	return r; \
}

X_SSL_CTX_WRAP(X_SSL_CTX_use_certificate_e, SSL_CTX_use_certificate)
X_SSL_CTX_WRAP(X_SSL_CTX_use_sign_certificate_e, SSL_CTX_use_sign_certificate)
X_SSL_CTX_WRAP(X_SSL_CTX_use_enc_certificate_e, SSL_CTX_use_enc_certificate)
X_SSL_CTX_WRAP(X_SSL_CTX_add_extra_chain_cert_e, SSL_CTX_add_extra_chain_cert)

#define X_SSL_CTX_KEY_WRAP(NAME, CALL) \
int NAME(SSL_CTX *ctx, EVP_PKEY *pkey, char *err, size_t errlen) { \
	int r; \
	X_ERR_INIT(err, errlen); \
	r = CALL(ctx, pkey); \
	X_ERR_ON(r != 1, err, errlen); \
	return r; \
}

X_SSL_CTX_KEY_WRAP(X_SSL_CTX_use_PrivateKey_e, SSL_CTX_use_PrivateKey)
X_SSL_CTX_KEY_WRAP(X_SSL_CTX_use_sign_PrivateKey_e, SSL_CTX_use_sign_PrivateKey)
X_SSL_CTX_KEY_WRAP(X_SSL_CTX_use_enc_PrivateKey_e, SSL_CTX_use_enc_PrivateKey)

SSL_CTX *X_SSL_CTX_new_e(const SSL_METHOD *method, char *err, size_t errlen) {
	SSL_CTX *c;
	X_ERR_INIT(err, errlen);
	c = SSL_CTX_new(method);
	X_ERR_ON(c == NULL, err, errlen);
	return c;
}

EC_KEY *X_EC_KEY_new_by_curve_name_e(int nid, char *err, size_t errlen) {
	EC_KEY *k;
	X_ERR_INIT(err, errlen);
	k = EC_KEY_new_by_curve_name(nid);
	X_ERR_ON(k == NULL, err, errlen);
	return k;
}

int X_SSL_CTX_set_tmp_ecdh_e(SSL_CTX *ctx, EC_KEY *key, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_CTX_set_tmp_ecdh(ctx, key);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

X509_STORE *X_X509_STORE_new_e(char *err, size_t errlen) {
	X509_STORE *s;
	X_ERR_INIT(err, errlen);
	s = X509_STORE_new();
	X_ERR_ON(s == NULL, err, errlen);
	return s;
}

int X_SSL_CTX_set_tmp_dh_e(SSL_CTX *ctx, DH *dh, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_CTX_set_tmp_dh(ctx, dh);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_X509_STORE_add_cert_e(X509_STORE *store, X509 *x, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = X509_STORE_add_cert(store, x);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_SSL_CTX_set_default_verify_file_e(SSL_CTX *ctx, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_CTX_set_default_verify_file(ctx);
	X_ERR_ON(r <= 0, err, errlen);
	return r;
}

int X_SSL_CTX_set_default_verify_dir_e(SSL_CTX *ctx, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_CTX_set_default_verify_dir(ctx);
	X_ERR_ON(r <= 0, err, errlen);
	return r;
}

int X_SSL_CTX_load_verify_locations_e(SSL_CTX *ctx, const char *cafile,
                                      const char *capath, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_CTX_load_verify_locations(ctx, cafile, capath);
	X_ERR_ON(r <= 0, err, errlen);
	return r;
}

int X_SSL_CTX_set_alpn_protos_e(SSL_CTX *ctx, const unsigned char *protos,
                                unsigned int len, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_CTX_set_alpn_protos(ctx, protos, len);
	X_ERR_ON(r != 0, err, errlen);
	return r;
}

int X_SSL_CTX_set_session_id_context_e(SSL_CTX *ctx, const unsigned char *sid,
                                       unsigned int len, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_CTX_set_session_id_context(ctx, sid, len);
	X_ERR_ON(r == 0, err, errlen);
	return r;
}

int X_SSL_CTX_set_cipher_list_e(SSL_CTX *ctx, const char *str, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_CTX_set_cipher_list(ctx, str);
	X_ERR_ON(r == 0, err, errlen);
	return r;
}

int X_SSL_CTX_set_ciphersuites_e(SSL_CTX *ctx, const char *str, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_CTX_set_ciphersuites(ctx, str);
	X_ERR_ON(r == 0, err, errlen);
	return r;
}

SSL *X_SSL_new_e(SSL_CTX *ctx, char *err, size_t errlen) {
	SSL *ssl;
	X_ERR_INIT(err, errlen);
	ssl = SSL_new(ctx);
	X_ERR_ON(ssl == NULL, err, errlen);
	return ssl;
}

int X_SSL_set_tlsext_host_name_e(SSL *ssl, const char *name, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_set_tlsext_host_name(ssl, name);
	X_ERR_ON(r == 0, err, errlen);
	return r;
}

SSL_SESSION *X_d2i_SSL_SESSION_e(const unsigned char **pp, long length,
                                 char *err, size_t errlen) {
	SSL_SESSION *sess;
	X_ERR_INIT(err, errlen);
	sess = d2i_SSL_SESSION(NULL, pp, length);
	X_ERR_ON(sess == NULL, err, errlen);
	return sess;
}

int X_SSL_set_session_e(SSL *ssl, SSL_SESSION *session, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = SSL_set_session(ssl, session);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_SSL_shutdown_e(SSL *ssl, int *out_errcode, int *out_errno,
                     char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	if (out_errcode != NULL)
		*out_errcode = 0;
	if (out_errno != NULL)
		*out_errno = 0;
	ERR_clear_error();
	r = SSL_shutdown(ssl);
	if (r <= 0) {
		if (out_errcode != NULL)
			*out_errcode = SSL_get_error(ssl, r);
		if (out_errno != NULL)
			*out_errno = errno;
		X_format_errors(err, errlen);
	}
	return r;
}

int X_EVP_CIPHER_CTX_ctrl_e(EVP_CIPHER_CTX *ctx, int type, int arg,
                            void *ptr, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_CIPHER_CTX_ctrl(ctx, type, arg, ptr);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

DH *X_PEM_read_bio_DHparams_e(BIO *bio, DH **dh, pem_password_cb *cb, void *u,
                              char *err, size_t errlen) {
	DH *p;
	X_ERR_INIT(err, errlen);
	p = PEM_read_bio_DHparams(bio, dh, cb, u);
	X_ERR_ON(p == NULL, err, errlen);
	return p;
}

int X_ENGINE_init_e(ENGINE *e, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = ENGINE_init(e);
	X_ERR_ON(r == 0, err, errlen);
	return r;
}

int X_BIO_write_e(BIO *bio, const void *buf, int len, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = BIO_write(bio, buf, len);
	X_ERR_ON(r < 0, err, errlen);
	return r;
}

int X509_NAME_add_entry_by_txt_e(X509_NAME *name, const char *field, int type,
                                 const unsigned char *bytes, int len, int loc, int set,
                                 char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = X509_NAME_add_entry_by_txt(name, field, type, bytes, len, loc, set);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X509_set_subject_name_e(X509 *x, X509_NAME *name, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = X509_set_subject_name(x, name);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X509_set_issuer_name_e(X509 *x, X509_NAME *name, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = X509_set_issuer_name(x, name);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

BIGNUM *BN_bin2bn_e(const unsigned char *s, int len, BIGNUM *ret, char *err, size_t errlen) {
	BIGNUM *r;
	X_ERR_INIT(err, errlen);
	r = BN_bin2bn(s, len, ret);
	X_ERR_ON(r == NULL, err, errlen);
	return r;
}

ASN1_INTEGER *BN_to_ASN1_INTEGER_e(const BIGNUM *bn, ASN1_INTEGER *ai,
                                   char *err, size_t errlen) {
	ASN1_INTEGER *r;
	X_ERR_INIT(err, errlen);
	r = BN_to_ASN1_INTEGER(bn, ai);
	X_ERR_ON(r == NULL, err, errlen);
	return r;
}

int X509_set_serialNumber_e(X509 *x, ASN1_INTEGER *serial, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = X509_set_serialNumber(x, serial);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

ASN1_TIME *X509_gmtime_adj_e(ASN1_TIME *s, long adj, char *err, size_t errlen) {
	ASN1_TIME *r;
	X_ERR_INIT(err, errlen);
	r = X509_gmtime_adj(s, adj);
	X_ERR_ON(r == NULL, err, errlen);
	return r;
}

int X509_set_pubkey_e(X509 *x, EVP_PKEY *pkey, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = X509_set_pubkey(x, pkey);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

X509_EXTENSION *X509V3_EXT_conf_nid_e(void *conf, X509V3_CTX *ctx, int nid,
                                      char *value, char *err, size_t errlen) {
	X509_EXTENSION *r;
	X_ERR_INIT(err, errlen);
	r = X509V3_EXT_conf_nid((LHASH_OF(CONF_VALUE) *)conf, ctx, nid, value);
	X_ERR_ON(r == NULL, err, errlen);
	return r;
}

int X509_add_ext_e(X509 *x, X509_EXTENSION *ex, int loc, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = X509_add_ext(x, ex, loc);
	X_ERR_ON(r <= 0, err, errlen);
	return r;
}

int PEM_write_bio_X509_e(BIO *bp, X509 *x, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = PEM_write_bio_X509(bp, x);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_X509_set_version_e(X509 *x, long version, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = X509_set_version(x, version);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

EVP_PKEY_CTX *X_EVP_PKEY_CTX_new_e(EVP_PKEY *pkey, ENGINE *e, char *err, size_t errlen) {
	EVP_PKEY_CTX *ctx;
	X_ERR_INIT(err, errlen);
	ctx = EVP_PKEY_CTX_new(pkey, e);
	X_ERR_ON(ctx == NULL, err, errlen);
	return ctx;
}

int X_EVP_DigestSignInit_e(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
                           const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey,
                           char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DigestSignInit(ctx, pctx, type, e, pkey);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_DigestSign_e(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen,
                       const unsigned char *tbs, size_t tbslen,
                       char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DigestSign(ctx, sigret, siglen, tbs, tbslen);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_DigestSignUpdate_e(EVP_MD_CTX *ctx, const void *data, size_t len,
                             char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DigestSignUpdate(ctx, data, len);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_DigestSignFinal_e(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen,
                            char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DigestSignFinal(ctx, sigret, siglen);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_DigestVerifyInit_e(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
                             const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey,
                             char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DigestVerifyInit(ctx, pctx, type, e, pkey);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_DigestVerify_e(EVP_MD_CTX *ctx, const unsigned char *sigret, size_t siglen,
                         const unsigned char *tbs, size_t tbslen,
                         char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DigestVerify(ctx, sigret, siglen, tbs, tbslen);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_DigestVerifyUpdate_e(EVP_MD_CTX *ctx, const void *data, size_t len,
                               char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DigestVerifyUpdate(ctx, data, len);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_DigestVerifyFinal_e(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen,
                              char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_DigestVerifyFinal(ctx, sig, siglen);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_PEM_write_bio_PKCS8PrivateKey_e(BIO *bp, EVP_PKEY *x, const EVP_CIPHER *enc,
                                      char *kstr, int klen, pem_password_cb *cb, void *u,
                                      char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = PEM_write_bio_PKCS8PrivateKey(bp, x, enc, kstr, klen, cb, u);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_PKEY_encrypt_init_e(EVP_PKEY_CTX *ctx, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_encrypt_init(ctx);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_PKEY_encrypt_e(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                         const unsigned char *in, size_t inlen, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_encrypt(ctx, out, outlen, in, inlen);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_PKEY_decrypt_init_e(EVP_PKEY_CTX *ctx, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_decrypt_init(ctx);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_PKEY_decrypt_e(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                         const unsigned char *in, size_t inlen, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_decrypt(ctx, out, outlen, in, inlen);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_PEM_write_bio_PrivateKey_traditional_e(BIO *bp, EVP_PKEY *x, const EVP_CIPHER *enc,
                                             unsigned char *kstr, int klen,
                                             pem_password_cb *cb, void *u,
                                             char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = PEM_write_bio_PrivateKey_traditional(bp, x, enc, kstr, klen, cb, u);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_PEM_write_bio_PrivateKey_e(BIO *bp, EVP_PKEY *x, const EVP_CIPHER *enc,
                                 unsigned char *kstr, int klen,
                                 pem_password_cb *cb, void *u,
                                 char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = PEM_write_bio_PrivateKey(bp, x, enc, kstr, klen, cb, u);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_i2d_PrivateKey_bio_e(BIO *bp, EVP_PKEY *pkey, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = i2d_PrivateKey_bio(bp, pkey);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_PEM_write_bio_PUBKEY_e(BIO *bp, EVP_PKEY *x, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = PEM_write_bio_PUBKEY(bp, x);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

EVP_PKEY *X_d2i_PrivateKey_bio_e(BIO *bp, EVP_PKEY **a, char *err, size_t errlen) {
	EVP_PKEY *r;
	X_ERR_INIT(err, errlen);
	r = d2i_PrivateKey_bio(bp, a);
	X_ERR_ON(r == NULL, err, errlen);
	return r;
}

EVP_PKEY *X_d2i_PUBKEY_e(EVP_PKEY **a, const unsigned char **pp, long length,
                         char *err, size_t errlen) {
	EVP_PKEY *r;
	X_ERR_INIT(err, errlen);
	r = d2i_PUBKEY(a, pp, length);
	X_ERR_ON(r == NULL, err, errlen);
	return r;
}

EVP_PKEY *X_PEM_read_bio_PUBKEY_e(BIO *bp, EVP_PKEY **x, pem_password_cb *cb, void *u,
                                  char *err, size_t errlen) {
	EVP_PKEY *r;
	X_ERR_INIT(err, errlen);
	r = PEM_read_bio_PUBKEY(bp, x, cb, u);
	X_ERR_ON(r == NULL, err, errlen);
	return r;
}

EVP_PKEY *X_d2i_PUBKEY_bio_e(BIO *bp, EVP_PKEY **a, char *err, size_t errlen) {
	EVP_PKEY *r;
	X_ERR_INIT(err, errlen);
	r = d2i_PUBKEY_bio(bp, a);
	X_ERR_ON(r == NULL, err, errlen);
	return r;
}

RSA *X_RSA_generate_key_e(int bits, unsigned long e, void (*cb)(int, int, void *),
                          void *cb_arg, char *err, size_t errlen) {
	RSA *r;
	X_ERR_INIT(err, errlen);
	r = RSA_generate_key(bits, e, cb, cb_arg);
	X_ERR_ON(r == NULL, err, errlen);
	return r;
}

int X_EVP_PKEY_assign_charp_e(EVP_PKEY *pkey, int type, char *key,
                              char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_assign(pkey, type, key);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

EVP_PKEY *X_EVP_PKEY_Q_keygen_sm2_e(char *err, size_t errlen) {
	EVP_PKEY *k;
	X_ERR_INIT(err, errlen);
	k = EVP_PKEY_Q_keygen(NULL, NULL, "SM2");
	X_ERR_ON(k == NULL, err, errlen);
	return k;
}

EVP_PKEY_CTX *X_EVP_PKEY_CTX_new_id_e(int id, ENGINE *e, char *err, size_t errlen) {
	EVP_PKEY_CTX *ctx;
	X_ERR_INIT(err, errlen);
	ctx = EVP_PKEY_CTX_new_id(id, e);
	X_ERR_ON(ctx == NULL, err, errlen);
	return ctx;
}

int X_EVP_PKEY_paramgen_init_e(EVP_PKEY_CTX *ctx, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_paramgen_init(ctx);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_PKEY_CTX_set_ec_paramgen_curve_nid_e(EVP_PKEY_CTX *ctx, int nid,
                                               char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, nid);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_PKEY_paramgen_e(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_paramgen(ctx, ppkey);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_EVP_PKEY_keygen_init_e(EVP_PKEY_CTX *ctx, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = EVP_PKEY_keygen_init(ctx);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}

int X_i2d_PUBKEY_bio_e(BIO *bp, EVP_PKEY *pkey, char *err, size_t errlen) {
	int r;
	X_ERR_INIT(err, errlen);
	r = i2d_PUBKEY_bio(bp, pkey);
	X_ERR_ON(r != 1, err, errlen);
	return r;
}
