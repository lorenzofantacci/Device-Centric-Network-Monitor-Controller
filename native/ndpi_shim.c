/* DCNMC original code, MIT. Dynamically links external nDPI LGPL-3.0-or-later. */
#include <ndpi_api.h>
#include <stdlib.h>
#include <string.h>
#if NDPI_MAJOR != 5 || NDPI_MINOR != 0
#error Build this adapter with the pinned nDPI 5.0 headers
#endif

/* Only opaque handles and primitive values cross the Python ABI. */
struct result {
  unsigned int master, application, category, confidence, state;
};
static void quiet_log(u_int16_t p, struct ndpi_detection_module_struct *m,
                      ndpi_log_level_t l, const char *file, const char *fn,
                      unsigned line, const char *format, ...) {
  (void)p; (void)m; (void)l; (void)file; (void)fn; (void)line; (void)format;
}
int dcnmc_abi(void) { return 1; }
const char *dcnmc_version(void) { return ndpi_revision(); }
unsigned int dcnmc_flow_size(void) { return sizeof(struct ndpi_flow_struct); }
void *dcnmc_open(void) {
  if(ndpi_get_api_version() != NDPI_API_VERSION ||
     ndpi_detection_get_sizeof_ndpi_flow_struct() != sizeof(struct ndpi_flow_struct))
    return NULL;
  struct ndpi_detection_module_struct *m = ndpi_init_detection_module(NULL);
  if(!m) return NULL;
  set_ndpi_debug_function(m, quiet_log);
  /* Suppress credential/HTTP metadata collection that is not needed here. */
  const char *http_metadata[] = {"metadata.req.content_type", "metadata.req.referer",
    "metadata.req.username", "metadata.req.password", "metadata.resp.content_type",
    "metadata.resp.server"};
  for(unsigned i = 0; i < sizeof(http_metadata)/sizeof(http_metadata[0]); ++i) {
    if(ndpi_set_config(m, "http", http_metadata[i], "disable") != NDPI_CFG_OK) {
      ndpi_exit_detection_module(m);
      return NULL;
    }
  }
  if(ndpi_set_config(m, NULL, "dpi.guess_on_giveup", "0") != NDPI_CFG_OK ||
     ndpi_set_config(m, NULL, "flow_risk.any", "disable") != NDPI_CFG_OK ||
     ndpi_finalize_initialization(m) != 0) {
    ndpi_exit_detection_module(m);
    return NULL;
  }
  return m;
}
void dcnmc_close(void *m) { if(m) ndpi_exit_detection_module(m); }
void *dcnmc_flow_new(void) {
  void *f = ndpi_flow_malloc(sizeof(struct ndpi_flow_struct));
  if(f) memset(f, 0, sizeof(struct ndpi_flow_struct));
  return f;
}
void dcnmc_flow_free(void *f) { if(f) ndpi_free_flow(f); }
static void copy_result(struct ndpi_flow_struct *f, ndpi_protocol p, struct result *r) {
  r->master = p.proto.master_protocol;
  r->application = p.proto.app_protocol;
  r->category = p.category;
  r->confidence = f->confidence;
  r->state = p.state;
}
int dcnmc_packet(void *m, void *f, const unsigned char *p,
                 unsigned int n, unsigned long long ms, struct result *r) {
  /* Require a complete, unfragmented IPv4 TCP/UDP datagram, never padding. */
  if(!m || !f || !p || n < 20 || n > 65535 || p[0] >> 4 != 4) return -1;
  unsigned int h = (p[0] & 15) * 4, total = (p[2] << 8) | p[3];
  if(h < 20 || total != n || h > n || (p[6] & 0x3f) || p[7]) return -1;
  if(p[9] == 6) {
    if(n < h + 20 || (p[h+12] >> 4) < 5 || n < h + (p[h+12] >> 4)*4u) return -1;
  } else if(p[9] == 17) {
    if(n < h + 8 || (((unsigned)p[h+4] << 8) | p[h+5]) != n-h) return -1;
  } else return -1;
  copy_result(f, ndpi_detection_process_packet(m, f, p, n, ms, NULL), r);
  return 0;
}
void dcnmc_finish(void *m, void *f, struct result *r) {
  copy_result(f, ndpi_detection_giveup(m, f), r);
}
const char *dcnmc_name(void *m, unsigned int kind, unsigned int id) {
  if(kind == 0) return ndpi_get_proto_name(m, id);
  if(kind == 1) return ndpi_category_get_name(m, id);
  return ndpi_confidence_get_name(id);
}
