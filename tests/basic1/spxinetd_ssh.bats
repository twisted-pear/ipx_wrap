setup() {
	load '/usr/lib/bats/bats-support/load'
	load '/usr/lib/bats/bats-assert/load'
}

setup_file() {
	sshpass -p "$ROOT_PW" ssh -o 'StrictHostKeyChecking=no' -p 7000 root@localhost /bin/true
}

@test "ssh whoami" {
	run sshpass -p "$ROOT_PW" ssh -p 7000 root@localhost whoami
	assert_success
	assert_output "root"
}

@test "ssh ps" {
	run sshpass -p "$ROOT_PW" ssh -p 7000 root@localhost ps aux
	assert_success
	assert_output --partial "spxinetd"
	assert_output --partial "sshd"
}

@test "scp txt-file cmp" {
	cp /home/ipxuser/ipx_wrap/README.md ./README_REMOTE.md
	sha256sum ./README_REMOTE.md > ./sum.txt
	rm ./README_REMOTE.md
	sshpass -p "$ROOT_PW" scp -P 7000 root@localhost:/home/ipxuser/ipx_wrap/README.md ./README_REMOTE.md
	run sha256sum -c ./sum.txt
	assert_success
	assert_output --partial "OK"
}

@test "scp bin-file cmp" {
	cp /home/ipxuser/ipx_wrap/ipx_wrap_mux ./ipx_wrap_mux_remote
	sha256sum ./ipx_wrap_mux_remote > ./sum.txt
	rm ./ipx_wrap_mux_remote
	sshpass -p "$ROOT_PW" scp -P 7000 root@localhost:/home/ipxuser/ipx_wrap/ipx_wrap_mux ./ipx_wrap_mux_remote
	run sha256sum -c ./sum.txt
	assert_success
	assert_output --partial "OK"
}
