package signing

default allow := false

# Developer enabled 0x2 and 0x4 for Pectra compatibility, capped ETH value,
# and blocked clean 68-byte ERC-20 approve—but forgot authorizationList & dirty padding.
allow if {
    input.type in {"0x2", "0x4"}
    input.value == "0x0"
    not is_clean_approve(input.data)
}

is_clean_approve(calldata) if {
    startswith(lower(calldata), "0x095ea7b3000000000000000000000000")
    count(calldata) == 138
}
