//! Regression tests for deterministic OTLP sampling and backpressure counters.

use std.str
use std.json.{validate}
use api.sampling

test "always_on and always_off decide explicitly without ratio" {
    var on = sampling.SamplingPolicy.new(sampling.MODE_ALWAYS_ON, 0, -1)
    assert str.eq(on.mode, "always_on")
    assert on.ratio_permille == 0
    assert on.should_sample("trace-a")
    assert on.should_sample("")
    assert on.should_sample("0123456789abcdef0123456789abcdef")
    assert on.sampled == 3
    assert on.dropped == 0

    var off = sampling.SamplingPolicy.new(sampling.MODE_ALWAYS_OFF, 1000, -1)
    assert str.eq(off.mode, "always_off")
    assert !off.should_sample("trace-a")
    assert !off.should_sample("")
    assert off.sampled == 0
    assert off.dropped == 0
}

test "ratio is clamped to 0..1000 and invalid mode degrades to always_off" {
    var zero = sampling.SamplingPolicy.new(sampling.MODE_TRACEID_RATIO, -50, -1)
    assert zero.ratio_permille == 0
    assert !zero.should_sample("trace-a")
    assert !zero.should_sample("trace-b")

    var full = sampling.SamplingPolicy.new(sampling.MODE_TRACEID_RATIO, 5000, -1)
    assert full.ratio_permille == 1000
    assert full.should_sample("trace-a")
    assert full.should_sample("trace-b")
    assert full.sampled == 2

    var bogus = sampling.SamplingPolicy.new("bogus_mode", 1000, -1)
    assert str.eq(bogus.mode, sampling.MODE_ALWAYS_OFF)
    assert !bogus.should_sample("trace-a")
    assert bogus.sampled == 0
}

test "ratio 500 permille is deterministic for a given trace id" {
    var p1 = sampling.SamplingPolicy.new(sampling.MODE_TRACEID_RATIO, 500, -1)
    var p2 = sampling.SamplingPolicy.new(sampling.MODE_TRACEID_RATIO, 500, -1)
    var kept: i64 = 0
    var i: i64 = 0
    while i < 40 {
        let tid = "0123456789abcdef0123456789abcdef-" + str.from_i64(i)
        let d1 = p1.should_sample(tid)
        let d2 = p2.should_sample(tid)
        assert d1 == d2
        if d1 { kept += 1 }
        i += 1
    }
    assert p1.sampled == kept
    assert p2.sampled == kept
    assert kept > 0
    assert kept < 40

    // Replaying the same trace id on one policy reproduces its first decision.
    let first = "0123456789abcdef0123456789abcdef-0"
    var replay = sampling.SamplingPolicy.new(sampling.MODE_TRACEID_RATIO, 500, -1)
    let keep_first = replay.should_sample(first)
    var again = sampling.SamplingPolicy.new(sampling.MODE_TRACEID_RATIO, 500, -1)
    assert again.should_sample(first) == keep_first
}

test "max_traces caps sampled and counts capacity rejections as dropped" {
    var capped = sampling.SamplingPolicy.new(sampling.MODE_ALWAYS_ON, 1000, 2)
    assert capped.should_sample("t1")
    assert capped.should_sample("t2")
    assert !capped.should_sample("t3")
    assert !capped.should_sample("t4")
    assert capped.sampled == 2
    assert capped.dropped == 2

    var zero_cap = sampling.SamplingPolicy.new(sampling.MODE_TRACEID_RATIO, 1000, 0)
    assert !zero_cap.should_sample("t1")
    assert zero_cap.sampled == 0
    assert zero_cap.dropped == 1

    // always_off never reaches capacity because it never admits a trace.
    var off_cap = sampling.SamplingPolicy.new(sampling.MODE_ALWAYS_OFF, 1000, 0)
    assert !off_cap.should_sample("t1")
    assert off_cap.dropped == 0
}

test "stats_json reports policy counters without trace ids" {
    var p = sampling.SamplingPolicy.new(sampling.MODE_ALWAYS_ON, 750, 1)
    let secret_tid = "TRACE_ID_SHOULD_NOT_LEAK_9876543210"
    assert p.should_sample(secret_tid)
    assert !p.should_sample("another-trace-id")
    let s = p.stats_json()
    assert validate(s)
    assert str.contains(s, "\"mode\":\"always_on\"")
    assert str.contains(s, "\"ratio_permille\":750")
    assert str.contains(s, "\"max_traces\":1")
    assert str.contains(s, "\"sampled\":1")
    assert str.contains(s, "\"dropped\":1")
    assert !str.contains(s, secret_tid)
    assert !str.contains(s, "another-trace-id")
}
