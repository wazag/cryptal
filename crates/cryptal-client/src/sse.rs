use cryptal_proto::ServerEvent;

/// Parse complete SSE events from an accumulating byte buffer.
///
/// Drains all complete events (terminated by a blank line) from `buf`,
/// returning them as a `Vec`. Any incomplete trailing bytes are left in `buf`.
///
/// Handles:
/// - `\n` and `\r\n` line endings
/// - `data: <json>` lines → deserialize to `ServerEvent`
/// - `event: <kind>` lines → ignored (we read `kind` from the JSON)
/// - `: keep-alive` comment lines → ignored
/// - blank lines that don't follow a `data:` line → ignored
pub fn parse_sse_chunk(buf: &mut Vec<u8>) -> Vec<ServerEvent> {
    let text = String::from_utf8_lossy(buf);

    // Normalise \r\n → \n so we only need to split on \n\n.
    let normalised = text.replace("\r\n", "\n");

    // Collect the byte position of the last complete event boundary (\n\n).
    // We need to know how many *original* bytes we consumed from `buf`.
    // Because the normalised string may differ in byte length (each \r\n → \n
    // shrinks by 1), we work in the normalised string and then figure out the
    // corresponding consumed length in the original buffer afterwards.
    let mut events = Vec::new();

    // Split the normalised text on blank lines.  The iterator yields segments
    // between \n\n separators.  We track which segments are "complete" (i.e.
    // not the last one, which could be a partial frame still being received).
    let segments: Vec<&str> = normalised.split("\n\n").collect();

    // All segments except the last one are complete (they were terminated by
    // a \n\n delimiter).
    let complete_count = segments.len().saturating_sub(1);

    for segment in segments.iter().take(complete_count) {
        // Find the `data:` line inside this SSE block.
        for line in segment.lines() {
            if let Some(json) = line.strip_prefix("data: ") {
                if let Ok(ev) = serde_json::from_str::<ServerEvent>(json) {
                    events.push(ev);
                }
                // Only one `data:` line per SSE event frame in our protocol.
                break;
            }
        }
    }

    // Determine how many bytes of `buf` we consumed (everything up to and
    // including the last \n\n / \r\n\r\n that terminated the last complete
    // segment) and drain those bytes from the buffer.
    if complete_count > 0 {
        let consumed_bytes = count_consumed_bytes(&text, complete_count);
        *buf = buf[consumed_bytes..].to_vec();
    }

    events
}

/// Count how many bytes of `original` correspond to `n` complete SSE event
/// blocks (i.e. n occurrences of the event separator: `\n\n` or `\r\n\r\n`).
fn count_consumed_bytes(original: &str, n: usize) -> usize {
    let bytes = original.as_bytes();
    let len = bytes.len();
    let mut found = 0usize;
    let mut i = 0usize;

    while i < len && found < n {
        // Look for \r\n\r\n or \n\n at position i.
        if i + 3 < len && &bytes[i..i + 4] == b"\r\n\r\n" {
            found += 1;
            i += 4;
        } else if i + 1 < len && &bytes[i..i + 2] == b"\n\n" {
            found += 1;
            i += 2;
        } else {
            i += 1;
        }
    }

    i
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_event_frame(kind: &str, project: &str) -> Vec<u8> {
        let json = format!(
            r#"{{"kind":"{kind}","project":"{project}","env":"dev","path":"/","name":"x","ts":0}}"#
        );
        format!("event: {kind}\ndata: {json}\n\n").into_bytes()
    }

    #[test]
    fn test_single_complete_event() {
        let mut buf = make_event_frame("secret.put", "acme");
        let events = parse_sse_chunk(&mut buf);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "secret.put");
        assert_eq!(events[0].project, "acme");
        assert!(
            buf.is_empty(),
            "buf should be drained after a complete event"
        );
    }

    #[test]
    fn test_two_events_in_one_buffer() {
        let mut buf = Vec::new();
        buf.extend(make_event_frame("secret.put", "proj1"));
        buf.extend(make_event_frame("secret.delete", "proj2"));
        let events = parse_sse_chunk(&mut buf);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, "secret.put");
        assert_eq!(events[1].kind, "secret.delete");
        assert!(buf.is_empty());
    }

    #[test]
    fn test_split_across_two_calls() {
        let full = make_event_frame("secret.put", "split");
        // Split roughly in the middle — before the terminating \n\n.
        let mid = full.len() / 2;
        let first_half = full[..mid].to_vec();
        let second_half = full[mid..].to_vec();

        let mut buf = first_half;
        // First call: no complete event yet.
        let events = parse_sse_chunk(&mut buf);
        assert_eq!(events.len(), 0, "no complete event yet");

        // Second call: append the rest.
        buf.extend(second_half);
        let events = parse_sse_chunk(&mut buf);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "secret.put");
        assert!(buf.is_empty());
    }

    #[test]
    fn test_keepalive_skipped() {
        let mut buf = b": keep-alive\n\n".to_vec();
        let events = parse_sse_chunk(&mut buf);
        assert_eq!(events.len(), 0, "keep-alive must not produce an event");
        assert!(buf.is_empty(), "buf should be drained");
    }

    #[test]
    fn test_crlf_line_endings() {
        let kind = "secret.put";
        let project = "crlf";
        let json = format!(
            r#"{{"kind":"{kind}","project":"{project}","env":"dev","path":"/","name":"x","ts":0}}"#
        );
        // Build a frame with \r\n line endings and \r\n\r\n event separator.
        let frame = format!("event: {kind}\r\ndata: {json}\r\n\r\n");
        let mut buf = frame.into_bytes();
        let events = parse_sse_chunk(&mut buf);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "secret.put");
        assert_eq!(events[0].project, "crlf");
        assert!(buf.is_empty());
    }

    /// An SSE frame that has only `data:` (empty value) and a blank-line
    /// terminator must produce zero events — the empty JSON cannot be
    /// deserialized as a `ServerEvent`.
    #[test]
    fn test_empty_data_field_yields_no_event() {
        // `data:\n\n` — empty data value, terminated by blank line.
        let mut buf = b"data:\n\n".to_vec();
        let events = parse_sse_chunk(&mut buf);
        assert_eq!(
            events.len(),
            0,
            "empty data field must produce no ServerEvent"
        );
        assert!(
            buf.is_empty(),
            "buf must be drained after the complete frame"
        );
    }

    /// A frame that contains `id:` and `event:` lines alongside a valid
    /// `data: <json>` line must produce exactly one event; unknown SSE fields
    /// must be skipped rather than causing the frame to be dropped.
    #[test]
    fn test_extra_sse_fields_skipped_event_still_emitted() {
        let kind = "secret.delete";
        let project = "extras";
        let json = format!(
            r#"{{"kind":"{kind}","project":"{project}","env":"dev","path":"/","name":"x","ts":0}}"#
        );
        // Frame with id: and event: fields that our parser doesn't act on.
        let frame = format!("id: 42\nevent: {kind}\ndata: {json}\n\n");
        let mut buf = frame.into_bytes();
        let events = parse_sse_chunk(&mut buf);
        assert_eq!(
            events.len(),
            1,
            "id:/event: fields must not cause the frame to be dropped"
        );
        assert_eq!(events[0].kind, "secret.delete");
        assert_eq!(events[0].project, "extras");
        assert!(buf.is_empty());
    }
}
