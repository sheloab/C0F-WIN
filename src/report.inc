/* report.inc - writes the per-run HTML report into the work folder (so it ends up inside the password-protected archive).
 * The report is the viewer page from the kit (report-viewer.html) with the run's identity stamped into it. It holds no collected data:
 * the analyst extracts the archive, opens the report and points it at the extracted folder. */
static void json_esc(char *o, size_t n, const char *s) {
  size_t k = 0; for (; *s && k + 8 < n; s++) { unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') { o[k++] = '\\'; o[k++] = (char)c; } else if (c == '<') { memcpy(o + k, "\\u003c", 6); k += 6; } else if (c < 0x20) { o[k++] = ' '; } else o[k++] = (char)c; }
  o[k] = 0;
}
static void write_report(void) {
  char src[PM], dst[PM], meta[2400], h[200], st[64], fn[PM], hc[300], hi[1000]; SYSTEMTIME t; GetLocalTime(&t);
  snprintf(src, sizeof src, "%s\\report-viewer.html", KIT); uint32_t len = 0; unsigned char *b = small_file(src, &len);
  if (!b) { item("REPORT-HTML", "HTML report (browse the collection)", "FAILED", "report-viewer.html is missing from the kit"); return; }
  const char *ph = "/*C0F-META*/{\"os\":\"\",\"host\":\"\",\"started\":\"\",\"case\":\"\",\"kit\":\"\"}"; char *at = strstr((char *)b, ph);
  if (!at) { free(b); item("REPORT-HTML", "HTML report (browse the collection)", "FAILED", "metadata placeholder not found in report-viewer.html"); return; }
  json_esc(h, sizeof h, HOST); snprintf(st, sizeof st, "%04d-%02d-%02d %02d:%02d:%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
  json_esc(hc, sizeof hc, CASE_ID); json_esc(hi, sizeof hi, INCIDENT);
  snprintf(meta, sizeof meta, "/*C0F-META*/{\"os\":\"windows\",\"host\":\"%s\",\"started\":\"%s\",\"case\":\"%s\",\"incident\":\"%s\",\"kit\":\"c0f.exe %s\"}", h, st, hc, hi, C0F_VERSION);
  size_t pl = strlen(ph), ml = strlen(meta); size_t tail = (size_t)len - (size_t)(at - (char *)b) - pl;
  snprintf(fn, sizeof fn, "C0F Windows %s-%04d%02d%02d %02d-%02d-%02d.html", HOST, t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
  for (char *q = fn; *q; q++) if (*q == '/' || *q == '\\' || *q == ':' || *q == '*' || *q == '?' || *q == '"' || *q == '<' || *q == '>' || *q == '|') *q = '_';
  snprintf(dst, sizeof dst, "%s\\%s", WORK, fn); FILE *f = fopen_u(dst, L"wb");
  if (!f) { free(b); item("REPORT-HTML", "HTML report (browse the collection)", "FAILED", "cannot write the report file"); return; }
  /* title: replace the text of <title> too */
  fwrite(b, 1, (size_t)(at - (char *)b), f); fwrite(meta, 1, ml, f); fwrite(at + pl, 1, tail, f); fclose(f); free(b);
  /* patch <title> in the written file */
  uint32_t l2 = 0; unsigned char *c = small_file(dst, &l2); if (c) { char *a = strstr((char *)c, "<title>"), *z = a ? strstr(a, "</title>") : NULL;
    if (a && z) { FILE *g = fopen_u(dst, L"wb"); if (g) { char ttl[300]; snprintf(ttl, sizeof ttl, "<title>C0F Windows %s", h); fwrite(c, 1, (size_t)(a - (char *)c), g); fwrite(ttl, 1, strlen(ttl), g); fwrite(z, 1, l2 - (size_t)(z - (char *)c), g); fclose(g); } } free(c); }
  snprintf(HTMLNAME, sizeof HTMLNAME, "%s", fn);
  char d[PM + 80]; snprintf(d, sizeof d, "%s (open it in a browser after extracting the archive, then choose the extracted folder)", fn); item("REPORT-HTML", "HTML report (browse the collection)", "OK", d);
}
