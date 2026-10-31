# Kovira creation timings

Patch applies to upstream revision 608ef4e4010bf83e2e78328e08f77efc051ad4d7.
Instrumentation changes timing logs only, not mutation ordering or semantics.
`creation_timing` reports per-inbound lock acquisition, writer submission,
transaction execution/commit and runtime completion with a per-inbound trace.
`creation_request` reports total modern clients/add request time.
`local_api_timing` reports API mutex wait and work time for calls over 100ms.
No credential or client configuration is logged. Traces are per inbound;
concurrent requests must not be correlated solely by adjacent log lines.
Production binary must be compiled for Alpine (musl/static), including real
frontend assets. Retain the original upstream image for rollback.
