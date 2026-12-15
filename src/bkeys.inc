/* bkeys.inc - exports the Chromium "os_crypt" master key of every collected browser profile with Windows DPAPI.
 * DPAPI only opens keys that belong to the account that runs c0f.exe (and only on the machine that created them);
 * keys of other accounts are reported as not exported. The key is what lets the report decrypt saved passwords.
 * parsed\browser-keys.json is SENSITIVE: it is inside the password-protected archive like the rest of the collection. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"
typedef struct { DWORD cb; BYTE *pb; } dpblob;
typedef BOOL (WINAPI *cud_t)(dpblob *, LPWSTR *, dpblob *, PVOID, PVOID, DWORD, dpblob *);
static int b64v(int c) { if (c >= 'A' && c <= 'Z') return c - 'A'; if (c >= 'a' && c <= 'z') return c - 'a' + 26; if (c >= '0' && c <= '9') return c - '0' + 52; if (c == '+') return 62; if (c == '/') return 63; return -1; }
static size_t b64dec(const char *s, size_t n, unsigned char *o) { size_t m = 0; unsigned acc = 0; int bits = 0; for (size_t i = 0; i < n; i++) { int v = b64v((unsigned char)s[i]); if (v < 0) continue; acc = (acc << 6) | (unsigned)v; bits += 6; if (bits >= 8) { bits -= 8; o[m++] = (unsigned char)((acc >> bits) & 0xff); } } return m; }
static void json_s(FILE *f, const char *s) { fputc('"', f); for (; *s; s++) { unsigned char c = (unsigned char)*s; if (c == '"' || c == '\\') { fputc('\\', f); fputc(c, f); } else if (c < 0x20) fprintf(f, "\\u%04x", c); else fputc(c, f); } fputc('"', f); }
static void ls_find(const char *dir, char (*names)[PM], int *n, int max) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2w(dir, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd); HANDLE hh = FindFirstFileW(w, &fd); if (hh == INVALID_HANDLE_VALUE) return;
  do { if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue; w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) ls_find(sub, names, n, max); }
    else if (!_wcsicmp(fd.cFileName, L"Local State") && *n < max) { snprintf(names[*n], PM, "%s", sub); (*n)++; } } while (FindNextFileW(hh, &fd));
  FindClose(hh);
}
static unsigned char *small_file(const char *path, uint32_t *len) {
  wchar_t w[PM]; u2w(path, w, PM); HANDLE f = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); if (f == INVALID_HANDLE_VALUE) return NULL;
  DWORD sz = GetFileSize(f, NULL); if (sz == 0 || sz == INVALID_FILE_SIZE || sz > (64u << 20)) { CloseHandle(f); return NULL; } unsigned char *b = (unsigned char *)malloc((size_t)sz + 1); DWORD got = 0;
  if (!b || !ReadFile(f, b, sz, &got, NULL) || got != sz) { CloseHandle(f); free(b); return NULL; } CloseHandle(f); b[sz] = 0; *len = sz; return b;
}
static void parse_browser_keys(void) {
  static char names[200][PM]; int n = 0; char rawdir[PM], p[PM]; snprintf(rawdir, sizeof rawdir, "%s\\raw\\files", WORK); ls_find(rawdir, names, &n, 200);
  if (!n) { item("PARSE-BKEYS", "browser password keys (Chromium, Windows DPAPI)", "NOT_FOUND", "no Chromium Local State file in the collection"); return; }
  HMODULE m = LoadLibraryA("crypt32.dll"); cud_t cud = m ? (cud_t)(void *)GetProcAddress(m, "CryptUnprotectData") : NULL;
  snprintf(p, sizeof p, "%s\\parsed", WORK); dir_make(p); snprintf(p, sizeof p, "%s\\parsed\\browser-keys.json", WORK); FILE *f = fopen_u(p, L"wb");
  if (!f) { item("PARSE-BKEYS", "browser password keys (Chromium, Windows DPAPI)", "FAILED", "cannot write parsed\\browser-keys.json"); return; }
  fprintf(f, "{\"note\":\"Chromium master keys unwrapped with Windows DPAPI by the account that ran c0f.exe. SENSITIVE: anyone with this file can decrypt that browser's saved passwords.\",\"keys\":[\n");
  int ok = 0, fail = 0, first = 1;
  for (int i = 0; i < n; i++) {
    uint32_t len = 0; unsigned char *b = small_file(names[i], &len); const char *status = "FAILED", *note = ""; char nbuf[200] = ""; unsigned char key[512]; DWORD klen = 0;
    char orig[PM]; const char *r = strstr(names[i], "\\raw\\files\\"); if (r && r[11] && r[12] == '\\') snprintf(orig, sizeof orig, "%c:%s", r[11], r + 12); else snprintf(orig, sizeof orig, "%s", names[i]);
    const char *br = strstr(orig, "\\Edge\\") ? "Edge" : strstr(orig, "Brave") ? "Brave" : strstr(orig, "Vivaldi") ? "Vivaldi" : strstr(orig, "Opera") ? "Opera" : "Chrome";
    if (!b) note = "Local State could not be read";
    else {
      char *k = strstr((char *)b, "\"encrypted_key\""); if (k) k = strchr(k + 15, ':'); if (k) k = strchr(k, '"');
      if (!k) { note = "no os_crypt encrypted_key in Local State (old profile, or a browser that does not use it)"; }
      else { k++; char *e = strchr(k, '"'); if (!e) note = "encrypted_key not terminated"; else {
        unsigned char *raw = (unsigned char *)malloc((size_t)(e - k) + 8); size_t rl = raw ? b64dec(k, (size_t)(e - k), raw) : 0;
        if (rl < 6 || memcmp(raw, "DPAPI", 5)) note = "encrypted_key does not start with DPAPI (unknown key format)";
        else if (!cud) note = "crypt32.dll / CryptUnprotectData not available";
        else { dpblob in, out; in.cb = (DWORD)(rl - 5); in.pb = raw + 5; out.cb = 0; out.pb = NULL;
          if (cud(&in, NULL, NULL, NULL, NULL, 0x1, &out) && out.cb > 0 && out.cb <= sizeof key) { memcpy(key, out.pb, out.cb); klen = out.cb; status = "OK"; LocalFree(out.pb); }
          else { snprintf(nbuf, sizeof nbuf, "DPAPI refused (Windows error %lu): the key belongs to another account or another computer; run C0F as that user", (unsigned long)GetLastError()); note = nbuf; } }
        free(raw); } }
      if (strstr((char *)b, "app_bound_encrypted_key") && !*nbuf && !strcmp(status, "OK")) { snprintf(nbuf, sizeof nbuf, "profile also has an app-bound (v20) key: passwords saved with v20 cannot be decrypted"); note = nbuf; }
      free(b); }
    if (!strcmp(status, "OK")) ok++; else fail++;
    fprintf(f, "%s{\"local_state\":", first ? "" : ",\n"); json_s(f, orig); fprintf(f, ",\"browser\":\"%s\",\"status\":\"%s\",\"key_hex\":\"", br, status);
    for (DWORD q = 0; q < klen; q++) fprintf(f, "%02x", key[q]); fprintf(f, "\",\"note\":"); json_s(f, note); fputc('}', f); first = 0; memset(key, 0, sizeof key);
  }
  fprintf(f, "\n]}\n"); fclose(f);
  char d[300]; snprintf(d, sizeof d, "%d Chromium profile key(s) found: %d exported, %d not exported (DPAPI only opens keys of the account running C0F); parsed\\browser-keys.json is sensitive", n, ok, fail);
  item("PARSE-BKEYS", "browser password keys (Chromium, Windows DPAPI)", ok ? (fail ? "PARTIAL" : "OK") : "FAILED", d);
}
#pragma GCC diagnostic pop
