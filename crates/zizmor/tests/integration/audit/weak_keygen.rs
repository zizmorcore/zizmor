use zizmor_dev::{Zizmor, input_under_test};

#[test]
fn test_weak_keygen() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .args(["--persona=pedantic"])
            .input(input_under_test("weak-keygen.yml"))
            .run()?,
        @r#"
    error[weak-keygen]: weak key generation
      --> @@INPUT@@:18:14
       |
    17 |       - name: vulnerable-1
       |         ---- this step
    18 |         run: ssh-keygen -t rsa -b 1024 -f /tmp/testkey -N ""
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ performs weak key generation here
       |
       = note: audit confidence → High

    error[weak-keygen]: weak key generation
      --> @@INPUT@@:22:14
       |
    21 |       - name: vulnerable-2
       |         ---- this step
    22 |         run: ssh-keygen -t rsa -b 512 -f /tmp/testkey -N ""
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ performs weak key generation here
       |
       = note: audit confidence → High

    error[weak-keygen]: weak key generation
      --> @@INPUT@@:26:14
       |
    25 |       - name: vulnerable-3
       |         ---- this step
    26 |         run: ssh-keygen -t rsa -b 2048 -f /tmp/testkey -N ""
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ performs weak key generation here
       |
       = note: audit confidence → High

    error[weak-keygen]: weak key generation
      --> @@INPUT@@:30:14
       |
    29 |       - name: vulnerable-4
       |         ---- this step
    30 |         run: ssh-keygen -t rsa -b 2560 -f /tmp/testkey -N ""
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ performs weak key generation here
       |
       = note: audit confidence → High

    error[weak-keygen]: weak key generation
      --> @@INPUT@@:34:14
       |
    33 |       - name: vulnerable-5
       |         ---- this step
    34 |         run: ssh-keygen -t dsa -f /tmp/testkey -N ""
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ performs weak key generation here
       |
       = note: audit confidence → High

    error[weak-keygen]: weak key generation
      --> @@INPUT@@:38:14
       |
    37 |       - name: vulnerable-6
       |         ---- this step
    38 |         run: ssh-keygen -t ecdsa -b 256 -f /tmp/testkey -N ""
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ performs weak key generation here
       |
       = note: audit confidence → High

    6 findings: 0 informational, 0 low, 0 medium, 6 high
    "#);

    Ok(())
}
