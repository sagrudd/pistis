# Internal Pistis iOS regression harness

The [qualification contract](../../docs/development/internal-ios-regression.md)
describes the source-only QR, onboarding and biometric tests, their modelled
effects and the remaining native, service and protected-admission gates.

Run `ios/RegressionHarness/run-source-regressions.sh` from the committed
candidate. Its [recipe](recipe.json) is not an approved Expedition task or a
release identity, and the script does not publish status.

For the separately selected INT-07 source pair, run
`ios/RegressionHarness/run-source-regressions.sh --combined-preflight-only IOS_CHECKOUT`
from its clean, reviewed execution checkout. The preflight verifies the selected
iOS checkout and logs the digest of the same recipe bytes used by the roster
guard. This mode exits before product tools and requires separate approval of
the execution checkout and offline resource for any combined test run.
