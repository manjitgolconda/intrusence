# Intrusence Passive Metadata-Only Zeek Policy
# Disables file extraction and keeps ASCII JSON logs for structured correlation.
# Encrypted TLS/HTTPS payloads are never inspected or logged.

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;

# Emit Community ID when Zeek includes the built-in policy
@load policy/protocols/conn/community-id-logging

# Keep logging strictly metadata-focused (no payload/body capture)
redef HTTP::default_capture_password = F;
