/*
 * Unit tests that need no network. The file includes tactless.c so that the
 * static parsers and cache helpers can be tested without widening the public
 * API; this target must not also link the tactless library.
 */
/* NOLINTNEXTLINE(bugprone-suspicious-include) */
#include "../tactless.c"

#include "acutest.h"

static void put32be(byte *p, uint32_t v) {
  p[0] = (byte)(v >> 24);
  p[1] = (byte)(v >> 16);
  p[2] = (byte)(v >> 8);
  p[3] = (byte)v;
}

/* Builds a one-chunk BLTE file around a chunk that starts with its mode. */
static byte *make_blte(const byte *chunk, size_t csz, uint32_t usz,
                       size_t *size, byte *ekey) {
  size_t hdr = 12 + 24;
  byte *s = calloc(1, hdr + csz);
  s[0] = 'B';
  s[1] = 'L';
  s[2] = 'T';
  s[3] = 'E';
  put32be(s + 4, (uint32_t)hdr);
  s[8] = 0xf;
  s[11] = 1;
  put32be(s + 12, (uint32_t)csz);
  put32be(s + 16, usz);
  if (csz) {
    memcpy(s + hdr, chunk, csz);
  }
  md5sum(s + hdr, csz, s + 20);
  md5sum(s, hdr, ekey);
  *size = hdr + csz;
  return s;
}

static void test_blte_plain(void) {
  byte chunk[] = {'N', 'a', 'b', 'c'};
  byte ekey[16];
  size_t size, out_size = 0;
  int zeros = 1;
  byte *s = make_blte(chunk, sizeof(chunk), 3, &size, ekey);
  byte *out = parse_blte(s, size, ekey, &out_size, &zeros);
  TEST_ASSERT(out != NULL);
  TEST_CHECK(out_size == 3);
  TEST_CHECK(memcmp(out, "abc", 3) == 0);
  TEST_CHECK(zeros == 0);
  free(out);
  free(s);
}

static void test_blte_zlib(void) {
  const char *text = "hello hello hello hello";
  byte chunk[128];
  uLongf zsize = sizeof(chunk) - 1;
  TEST_ASSERT(compress(chunk + 1, &zsize, (const Bytef *)text, strlen(text)) ==
              Z_OK);
  chunk[0] = 'Z';
  byte ekey[16];
  size_t size, out_size = 0;
  int zeros = 1;
  byte *s = make_blte(chunk, zsize + 1, (uint32_t)strlen(text), &size, ekey);
  byte *out = parse_blte(s, size, ekey, &out_size, &zeros);
  TEST_ASSERT(out != NULL);
  TEST_CHECK(out_size == strlen(text));
  TEST_CHECK(memcmp(out, text, out_size) == 0);
  free(out);
  free(s);
}

static void test_blte_encrypted_sets_zeros(void) {
  byte chunk[] = {'E', 1, 2, 3, 4};
  byte ekey[16];
  size_t size, out_size = 0;
  int zeros = 0;
  byte *s = make_blte(chunk, sizeof(chunk), 8, &size, ekey);
  byte *out = parse_blte(s, size, ekey, &out_size, &zeros);
  TEST_ASSERT(out != NULL);
  TEST_CHECK(out_size == 8);
  TEST_CHECK(zeros == 1);
  free(out);
  free(s);
}

/* A plain chunk longer than its declared size used to overflow the heap. */
static void test_blte_plain_size_mismatch(void) {
  byte chunk[65];
  chunk[0] = 'N';
  memset(chunk + 1, 'A', sizeof(chunk) - 1);
  byte ekey[16];
  size_t size, out_size;
  int zeros;
  byte *s = make_blte(chunk, sizeof(chunk), 8, &size, ekey);
  TEST_CHECK(parse_blte(s, size, ekey, &out_size, &zeros) == NULL);
  free(s);
}

/* A zero-length chunk has no mode byte to read. */
static void test_blte_empty_chunk(void) {
  byte ekey[16];
  size_t size, out_size;
  int zeros;
  byte *s = make_blte(NULL, 0, 8, &size, ekey);
  TEST_CHECK(parse_blte(s, size, ekey, &out_size, &zeros) == NULL);
  free(s);
}

/* Builds an encoding header; the caller fills in the rest. */
static void make_encoding_header(byte *s, uint32_t cekey_pages,
                                 uint32_t espec_pages, uint32_t espec_size) {
  s[0] = 'E';
  s[1] = 'N';
  s[2] = 1;
  s[3] = 16;
  s[4] = 16;
  s[6] = 4;
  s[8] = 4;
  put32be(s + 9, cekey_pages);
  put32be(s + 13, espec_pages);
  s[17] = 0;
  put32be(s + 18, espec_size);
}

static void test_encoding_one_entry(void) {
  size_t n = 22 + 32 + 4096;
  byte *s = calloc(1, n);
  make_encoding_header(s, 1, 0, 0);
  byte *index = s + 22;
  byte *page = index + 32;
  page[0] = 1; /* one ekey */
  memset(page + 6, 0xaa, 16);
  memset(page + 22, 0xbb, 16);
  memcpy(index, page + 6, 16);
  md5sum(page, 4096, index + 16);
  struct tactless_encoding e;
  TEST_ASSERT(tactless_encoding_parse(s, n, &e) == 1);
  TEST_CHECK(e.n == 1);
  TEST_CHECK(e.data[0] == 0xaa && e.data[16] == 0xbb);
  tactless_encoding_free(&e);
  free(s);
}

/* Sizes chosen so the old 32-bit size check wrapped and passed. */
static void test_encoding_size_wraps(void) {
  byte s[64];
  memset(s, 0, sizeof(s));
  make_encoding_header(s, 1, 0, 0xFFFFFFFFu - 22 - 4128 + 40);
  struct tactless_encoding e;
  TEST_CHECK(tactless_encoding_parse(s, sizeof(s), &e) == 0);
}

static void test_encoding_too_many_pages(void) {
  byte s[64];
  memset(s, 0, sizeof(s));
  make_encoding_header(s, 0xFFFFFFFFu, 0xFFFFFFFFu, 0);
  struct tactless_encoding e;
  TEST_CHECK(tactless_encoding_parse(s, sizeof(s), &e) == 0);
}

static void test_byte_readers(void) {
  const byte b[4] = {0xff, 0x01, 0x02, 0x03};
  TEST_CHECK(uint32be(b) == 0xff010203u);
  TEST_CHECK(uint32le(b) == 0x030201ffu);
  TEST_CHECK(uint24be(b) == 0xff0102u);
  TEST_CHECK(uint16be(b) == 0xff01u);
}

/*
 * Bytes that text-mode I/O would change on Windows, written twice to the same
 * path so that replacing an existing cache file is covered too.
 */
static void test_cache_file_round_trip(void) {
  const char *fn = "tactless_test_cache.bin";
  const byte first[] = {'a', '\n', '\r', '\n', 0x1a, 0x00, 'z'};
  const byte second[] = {'\n', '\n', 0x1a, 0xff};
  size_t size = 0;
  remove(fn);
  TEST_ASSERT(writeall(fn, first, sizeof(first)));
  byte *got = tactless_readfile(fn, &size);
  TEST_ASSERT(got != NULL);
  TEST_CHECK(size == sizeof(first));
  TEST_CHECK(memcmp(got, first, sizeof(first)) == 0);
  free(got);
  TEST_ASSERT(writeall(fn, second, sizeof(second)));
  got = tactless_readfile(fn, &size);
  TEST_ASSERT(got != NULL);
  TEST_CHECK(size == sizeof(second));
  TEST_CHECK(memcmp(got, second, sizeof(second)) == 0);
  free(got);
  remove(fn);
}

TEST_LIST = {
    {"blte_plain", test_blte_plain},
    {"blte_zlib", test_blte_zlib},
    {"blte_encrypted_sets_zeros", test_blte_encrypted_sets_zeros},
    {"blte_plain_size_mismatch", test_blte_plain_size_mismatch},
    {"blte_empty_chunk", test_blte_empty_chunk},
    {"encoding_one_entry", test_encoding_one_entry},
    {"encoding_size_wraps", test_encoding_size_wraps},
    {"encoding_too_many_pages", test_encoding_too_many_pages},
    {"byte_readers", test_byte_readers},
    {"cache_file_round_trip", test_cache_file_round_trip},
    {NULL, NULL},
};
