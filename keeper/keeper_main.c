/*
 * Standalone CLI entry point for Ayana keeper (Android libayanakeeper.so and
 * Linux host test binary build/bin/ayana-keeper).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "keeper.h"

int main(int argc, char **argv) {
  struct ayana_keeper_cfg cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.container_id = 1ULL;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--lock") == 0 && i + 1 < argc) {
      cfg.lock_path = argv[++i];
    } else if (strcmp(argv[i], "--state") == 0 && i + 1 < argc) {
      cfg.state_path = argv[++i];
    } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
      cfg.sock_path = argv[++i];
    } else if (strcmp(argv[i], "--nonblock") == 0) {
      cfg.nonblock_lock = 1;
    } else {
      fprintf(stderr, "usage: ayana-keeper --lock FILE --state FILE --sock PATH [--nonblock]\n");
      return 2;
    }
  }
  if (!cfg.lock_path || !cfg.state_path || !cfg.sock_path) {
    fprintf(stderr, "usage: ayana-keeper --lock FILE --state FILE --sock PATH [--nonblock]\n");
    return 2;
  }
  int rc = ayana_keeper_run(&cfg);
  return (rc == 0) ? 0 : 1;
}
