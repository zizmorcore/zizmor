use zizmor_dev::{Zizmor, input_under_test};

#[test]
fn test_hardcoded_container_credentials() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test("hardcoded-credentials.yml"))
            .run()?,
        @"
    error[hardcoded-container-credentials]: hardcoded credential in GitHub Actions container configurations
      --> @@INPUT@@:22:9
       |
    18 |     container:
       |     --------- this container definition
    ...
    22 |         password: hackme
       |         ^^^^^^^^^^^^^^^^ uses a hard-coded credential here
       |
       = note: audit confidence → High

    error[hardcoded-container-credentials]: hardcoded credential in GitHub Actions container configurations
      --> @@INPUT@@:34:11
       |
    30 |       fake-service:
       |       ------------ this service definition
    ...
    34 |           password: hackme
       |           ^^^^^^^^^^^^^^^^ uses a hard-coded credential here
       |
       = note: audit confidence → High

    3 findings (1 suppressed): 0 informational, 0 low, 0 medium, 2 high
    "
    );

    Ok(())
}
