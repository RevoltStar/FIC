#pragma once

#include <stdint.h>

#define FIC_SSH_PRIMARY_DATA_KEY "fic.ssh.primary.v2"
#define FIC_SSH_PRIMARY_VERSION 1u

enum FicSshPrimaryMethod {
    FIC_SSH_PRIMARY_PASSWORD = 1,
    FIC_SSH_PRIMARY_ED25519 = 2,
};

struct FicSshPrimaryEvidence {
    uint32_t version;
    uint32_t method;
    uint32_t uid;
    char user[256];
};
