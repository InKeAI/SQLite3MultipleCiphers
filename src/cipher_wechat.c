/*
** Name:        cipher_wechat.c
** Purpose:     Read-only codec for the WeChat SQLCipher-compatible page layout
**
** The current WeChat desktop databases expose an already-derived 32-byte
** AES key.  Each 4096-byte page contains 80 reserved bytes at the end.  The
** first 16 bytes of page 1 are the database salt; the encrypted payload is
** page[16:4016] on page 1 and page[0:4016] on all other pages.  The first
** 16 bytes of the reserved area are the page IV.  This codec intentionally
** implements the read path only; write/rekey semantics require an independent
** fixture-backed specification of WeChat's HMAC and WAL format.
*/

#include "cipher_common.h"

#if HAVE_CIPHER_AES_256_CBC

#define CIPHER_NAME_WECHAT "wechat"
#define WECHAT_PAGE_SIZE 4096
#define WECHAT_RESERVED_SIZE 80
#define WECHAT_KEY_SIZE KEYLENGTH_AES256

SQLITE_PRIVATE CipherParams mcWechatParams[] =
{
  { "page_size", WECHAT_PAGE_SIZE, WECHAT_PAGE_SIZE, 512, SQLITE_MAX_PAGE_SIZE },
  { "reserved_size", WECHAT_RESERVED_SIZE, WECHAT_RESERVED_SIZE, 80, 80 },
  CIPHER_PARAMS_SENTINEL
};

typedef struct _WechatCipher
{
  int       m_pageSize;
  int       m_reserved;
  int       m_keyLength;
  uint8_t   m_key[WECHAT_KEY_SIZE];
  Rijndael* m_aes;
} WechatCipher;

static void*
AllocateWechatCipher(sqlite3* db)
{
  WechatCipher* cipher = (WechatCipher*) sqlite3_malloc(sizeof(WechatCipher));
  if (cipher != NULL)
  {
    cipher->m_aes = (Rijndael*) sqlite3_malloc(sizeof(Rijndael));
    if (cipher->m_aes == NULL)
    {
      sqlite3_free(cipher);
      return NULL;
    }
    cipher->m_pageSize = WECHAT_PAGE_SIZE;
    cipher->m_reserved = WECHAT_RESERVED_SIZE;
    cipher->m_keyLength = WECHAT_KEY_SIZE;
    memset(cipher->m_key, 0, sizeof(cipher->m_key));
    RijndaelCreate(cipher->m_aes);
  }
  return cipher;
}

static void
FreeWechatCipher(void* value)
{
  WechatCipher* cipher = (WechatCipher*) value;
  if (cipher == NULL)
  {
    return;
  }
  sqlite3mcSecureZeroMemory(cipher->m_aes, sizeof(Rijndael));
  sqlite3_free(cipher->m_aes);
  sqlite3mcSecureZeroMemory(cipher, sizeof(WechatCipher));
  sqlite3_free(cipher);
}

static void
CloneWechatCipher(void* valueTo, void* valueFrom)
{
  WechatCipher* to = (WechatCipher*) valueTo;
  WechatCipher* from = (WechatCipher*) valueFrom;
  to->m_pageSize = from->m_pageSize;
  to->m_reserved = from->m_reserved;
  to->m_keyLength = from->m_keyLength;
  memcpy(to->m_key, from->m_key, sizeof(to->m_key));
  RijndaelInvalidate(to->m_aes);
  RijndaelInvalidate(from->m_aes);
}

static int
GetLegacyWechatCipher(void* value)
{
  (void) value;
  return 0;
}

static int
GetPageSizeWechatCipher(void* value)
{
  return ((WechatCipher*) value)->m_pageSize;
}

static int
GetReservedWechatCipher(void* value)
{
  return ((WechatCipher*) value)->m_reserved;
}

static unsigned char*
GetSaltWechatCipher(void* value)
{
  (void) value;
  return NULL;
}

static void
GenerateKeyWechatCipher(void* value, char* userPassword, int passwordLength,
                        int rekey, unsigned char* cipherSalt)
{
  WechatCipher* cipher = (WechatCipher*) value;
  (void) rekey;
  (void) cipherSalt;

  /* WeChat supplies an already-derived raw AES-256 key. */
  memset(cipher->m_key, 0, sizeof(cipher->m_key));
  if (userPassword != NULL && passwordLength > 0)
  {
    (void) sqlite3mcExtractRawKey(userPassword, passwordLength, 1,
                                  cipher->m_keyLength, KEYSALT_LENGTH,
                                  cipher->m_key, NULL);
  }
}

static int
DecryptWechatPage(void* value, int page, unsigned char* data, int len,
                  int reserved, int hmacCheck)
{
  WechatCipher* cipher = (WechatCipher*) value;
  unsigned char iv[16];
  unsigned char* encrypted;
  int encryptedLength;
  int result;

  (void) hmacCheck;
  if (data == NULL || page <= 0 || len != cipher->m_pageSize ||
      reserved != cipher->m_reserved || len < reserved + 16 ||
      ((len - reserved) % 16) != 0)
  {
    return (page == 1) ? SQLITE_NOTADB : SQLITE_CORRUPT;
  }

  memcpy(iv, data + len - reserved, sizeof(iv));
  encrypted = data + ((page == 1) ? 16 : 0);
  encryptedLength = len - reserved - ((page == 1) ? 16 : 0);

  result = RijndaelInit(cipher->m_aes,
                        RIJNDAEL_Direction_Mode_CBC,
                        RIJNDAEL_Direction_Decrypt,
                        cipher->m_key,
                        RIJNDAEL_Direction_KeyLength_Key32Bytes,
                        iv);
  if (result != RIJNDAEL_SUCCESS ||
      RijndaelBlockDecrypt(cipher->m_aes, encrypted, encryptedLength * 8,
                           encrypted) < 0)
  {
    return (page == 1) ? SQLITE_NOTADB : SQLITE_CORRUPT;
  }

  if (page == 1)
  {
    memcpy(data, SQLITE_FILE_HEADER, 16);
  }
  memset(data + len - reserved, 0, reserved);
  return SQLITE_OK;
}

static int
EncryptWechatPage(void* value, int page, unsigned char* data, int len,
                  int reserved)
{
  (void) value;
  (void) page;
  (void) data;
  (void) len;
  (void) reserved;
  /* The first implementation is intentionally read-only. */
  return SQLITE_READONLY;
}

SQLITE_PRIVATE const CipherDescriptor mcWechatDescriptor =
{
  CIPHER_NAME_WECHAT,
  AllocateWechatCipher,
  FreeWechatCipher,
  CloneWechatCipher,
  GetLegacyWechatCipher,
  GetPageSizeWechatCipher,
  GetReservedWechatCipher,
  GetSaltWechatCipher,
  GenerateKeyWechatCipher,
  EncryptWechatPage,
  DecryptWechatPage
};

#endif
