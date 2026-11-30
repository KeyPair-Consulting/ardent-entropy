# ARDent Entropy Provider Change Log

This file contains an overview of all changes contained in each release version.

## Current Status

The current status is "In development".

## Revision History

### Pre-Release Candidate 1

Work is ongoing toward the initial project version.

As major TODO items are addressed, they are noted here:

#### Provider-owned logging context refactor

Replaced global logger lifecycle with provider-owned `ARDENT_LOGGING_CTX`.  The handle is shared/cached by several subsystems for quick access.
