setup() {
	load '/usr/lib/bats/bats-support/load'
	load '/usr/lib/bats/bats-assert/load'
}

@test "Ping far 1" {
	run ./ipxping -c 2 0000ffff.00deadffff00.0000 0000f000.00dead000002.9086
	assert_success
	assert_output --partial "from 0000f000.00dead000002.9086"
}

@test "Ping far 2" {
	run ./ipxping -c 2 0000ffff.00deadffff00.0000 0000f100.00dead010002.9086
	assert_success
	assert_output --partial "from 0000f100.00dead010002.9086"
}

@test "Ping prop" {
	run ./ipxping -c 2 -t 0x14 -a 0000ffff.00deadffff00.0000 0000ffff.ffffffffffff.9086
	assert_success
	assert_output --partial "from 0000ffff.00deadffff01.9086"
	assert_output --partial "from 0000ffff.00deadffff02.9086"
	assert_output --partial "from 0000f080.00dead008002.9086"
	assert_output --partial "from 0000f180.00dead018002.9086"
	assert_output --partial "from 0000f040.00dead004002.9086"
	assert_output --partial "from 0000f140.00dead014002.9086"
	assert_output --partial "from 0000f020.00dead002002.9086"
	assert_output --partial "from 0000f120.00dead012002.9086"
	assert_output --partial "from 0000f010.00dead001002.9086"
	assert_output --partial "from 0000f110.00dead011002.9086"
	assert_output --partial "from 0000f008.00dead000802.9086"
	assert_output --partial "from 0000f108.00dead010802.9086"
	assert_output --partial "from 0000f004.00dead000402.9086"
	assert_output --partial "from 0000f104.00dead010402.9086"
	assert_output --partial "from 0000f002.00dead000202.9086"
	assert_output --partial "from 0000f102.00dead010202.9086"
	assert_output --partial "from 0000f001.00dead000102.9086"
	assert_output --partial "from 0000f101.00dead010102.9086"
	refute_output --partial "from 0000f000.00dead000002.9086"
	refute_output --partial "from 0000f100.00dead010002.9086"
}
