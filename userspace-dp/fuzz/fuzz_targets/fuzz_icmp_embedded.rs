#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    xpf_userspace_dp_fuzz::fuzz_targets::fuzz_icmp_embedded(data);
});
