# Copyright (C) 2025-2026 Interpretica Unipessoal Lda

tests = [ 'prologue', 'dns_basic', 'dns_fuzz', 'dns_tcp_fuzz', 'dns_resp_fuzz', 'dns_arch_reality', 'epilogue' ]

foreach test : tests
    test_exe = test
    test_c = test + '.c'
    package_tests_c += [ test_c ]
    executable(test_exe, test_c, install: true, install_dir: package_dir,
               dependencies: test_deps)
endforeach

install_data([ 'package.xml' ], install_dir: package_dir)
