# Frozen V1 HTTP responses

`v1_http_baseline.jsonl` contains responses from the SQLite traffic backend at
`bd2a951`. Each row records the test module and call-site line at that commit,
the full request URI, the status code, and the complete response body. Response
array order comes from the original server response.

In a checkout of `bd2a951`, replace the `ok(&sqlite, uri).await` calls in
`store/tests.rs` and `store/tests/device_heartbeat_attribution.rs` with calls to the following helper.
Keep the replacement on the same line as the original call. In the same fixture,
pass `DAY` as the final argument to `persist_classified_batch` to fix the gateway
receive timestamp while leaving the flow timestamps intact.

```rust
async fn capture_v1(module: &str, line: u32, state: &CollectorState, uri: &str) -> Value {
    let (status, body) = get(state, uri).await;
    println!("V1_HTTP {}", json!([module, line, uri, status.as_u16(), body]));
    assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    body
}
```

Pass `module_path!(), line!(), &sqlite, uri` to the helper, preserving each
original URI expression. Capture the responses with:

```sh
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib NETQMON_DPI_ENABLED=false \
  cargo test --locked -p netqmon-collector --features storage-v2 --lib \
  query_api::store::tests -- --nocapture --test-threads=1 > v1-http.log
```

Extract each JSON array after `V1_HTTP `, take the last component of the module
path, deduplicate identical rows, and sort by module, line, and URI.

For `src/tests/clickhouse_v1_http_baseline.jsonl`, use
`grouped_pages_match_file_sqlite_and_clickhouse` at the same commit. Keep its
SQLite seed, use a clone of the SQLite router for the second side during capture,
and log each SQLite response as `[uri, status, body]` before returning it.
Run the capture with:

```sh
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib NETQMON_DPI_ENABLED=false \
  cargo test --locked -p netqmon-collector --features storage-v2 --lib \
  grouped_pages_match_file_sqlite_and_clickhouse -- \
  --ignored --nocapture --test-threads=1
```

`retention_http_baseline.jsonl` was captured at `d0ccbd7`. Each row
records the retention phase, request URI, and response body. The test
consumes the rows in order across the before, evicted, and restarted
phases.
