setup() {
	load '/usr/lib/bats/bats-support/load'
	load '/usr/lib/bats/bats-assert/load'
}

@test "Ping prop" {
	run ./ipxping -c 2 -t 0x14 -a 00000001.00dead000101.0000 00000001.ffffffffffff.9086
	assert_success
	refute_output --partial "from 00000001.00dead000101.9086"
	assert_output --partial "from 00000001.00dead00010f.9086"
	refute_output --partial "from 00000002.00dead00020f.9086"
	assert_output --partial "from 00000002.00dead000202.9086"
	refute_output --partial "from 00000003.00dead00030f.9086"
	assert_output --partial "from 00000003.00dead000303.9086"
}
