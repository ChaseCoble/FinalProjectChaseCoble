# Decisions

- AgentToken stores only a sha256 hash; the plaintext is shown exactly once at mint/regeneration and is never recoverable afterward — lost tokens are replaced, not retrieved.
- Flashed messages use session-backed storage, not cookie storage, so the one-time token display doesn't also ride in a client-readable cookie.
