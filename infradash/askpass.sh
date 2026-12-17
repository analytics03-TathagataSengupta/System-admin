#!/bin/sh
# Called by ssh when it needs a secret. Answers only the two prompts we expect.
case "$1" in
  *passphrase*) printf '%s\n' "$SSH_KEY_PASSPHRASE" ;;
  *password*)   printf '%s\n' "$INFRADASH_SSH_PASSWORD" ;;
  *) exit 1 ;;
esac
