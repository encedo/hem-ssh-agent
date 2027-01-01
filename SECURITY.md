# Security policy

## Reporting

Write to **security@encedo.com** ([OpenPGP key](https://encedo.com/.well-known/security_encedo_com.gpg)).
Say what you found, how to reproduce it, and which version or commit. Please do
not open a public issue for something that can hurt users before it is fixed.

## Scope

This repository: the agent, the command line, the window and the packages in the
releases. The HEM firmware and the SDKs (`hem-sdk-rust`, `hem-sdk-go`) have
repositories of their own; the same address takes reports about them.

Findings of interest, for example:

- a signature made without the approval the settings ask for;
- a key, a token or the HEM password reaching a program or a user that should
  not have it;
- text from a server or another program running as code, or hiding on the phone
  what is being signed.

A program that already runs as you can ask the agent for signatures, as with any
SSH agent. That is what the approval and *Lock* are for.

## Versions

Fixes go into the newest release. 0.1.0 has a known hole on Windows: a server
given a forwarded agent could run commands through the notification text. It is
fixed in later releases; please update.
