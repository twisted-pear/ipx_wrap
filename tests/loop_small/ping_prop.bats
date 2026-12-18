setup() {
	load '/usr/lib/bats/bats-support/load'
	load '/usr/lib/bats/bats-assert/load'
}

@test "Ping hop 1" {
	run ./ipxping -c 2 0000ffff.00deadffff00.0000 0000ffff.00deadffff01.9086
	assert_success
	assert_output --partial "from 0000ffff.00deadffff01.9086"
}

@test "Ping hop 1 far" {
	run ./ipxping -c 2 0000ffff.00deadffff00.0000 0000aaaa.00deadaaaa01.9086
	assert_success
	assert_output --partial "from 0000aaaa.00deadaaaa01.9086"
}

@test "Ping hop 2" {
	run ./ipxping -c 2 0000ffff.00deadffff00.0000 0000ffff.00deadffff02.9086
	assert_success
	assert_output --partial "from 0000ffff.00deadffff02.9086"
}

@test "Ping hop 2 far" {
	run ./ipxping -c 2 0000ffff.00deadffff00.0000 0000aaaa.00deadaaaa02.9086
	assert_success
	assert_output --partial "from 0000aaaa.00deadaaaa02.9086"
}

@test "Ping prop" {
	run ./ipxping -c 2 -t 0x14 -a 0000ffff.00deadffff00.0000 0000ffff.ffffffffffff.9086
	assert_success
	assert_output --partial "from 0000ffff.00deadffff01.9086"
	assert_output --partial "from 0000ffff.00deadffff02.9086"
	assert_output --partial "from 0000aaaa.00deadaaaa01.9086"
	assert_output --partial "from 0000aaaa.00deadaaaa02.9086"
	refute_output --partial "from 0000ffff.00deadffff00.9086"
}
