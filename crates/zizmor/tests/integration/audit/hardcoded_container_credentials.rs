use zizmor_dev::{Zizmor, input_under_test};

#[test]
fn test_hardcoded_container_credentials() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test("hardcoded-credentials.yml"))
            .run()?,
        @"
    error[hardcoded-container-credentials]: hardcoded credential in GitHub Actions container configurations
      --> @@INPUT@@:20:7
       |
    20 | /       credentials:
    21 | |         username: user
    22 | |         password: hackme
       | |________________________^ container registry password is hard-coded
       |
       = note: audit confidence → High

    2 findings (1 suppressed): 0 informational, 0 low, 0 medium, 1 high
    "
    );

    Ok(())
}
