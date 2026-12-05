# Deploy ANCHOR contracts on your FISCO BCOS development group

Use a FISCO BCOS 3.x, non-SM, EVM development group that you control. Configure
its SDK TOML, local account and certificates outside the repository using the
[Java SDK quick start](https://fisco-bcos-30-en-document.readthedocs.io/en/latest/docs/sdk/java_sdk/quick_start.html).
Record your group and chain ID. The example uses Java 17, Maven and Java SDK
3.6.0, with the SDK's
[ABI-and-bytecode deployment API](https://fisco-bcos-doc.readthedocs.io/zh-cn/release-3/docs/sdk/java_sdk/assemble_transaction.html).
The helper checks the explicit group and chain ID before submitting a
transaction. Use only your development configuration and authorized signer.

**Restrict writes before deployment.** The round recorder checks the submitted
record's structure, but it does not authenticate the caller or check that the
evidence is complete. Use a group with FISCO BCOS authorization enabled.
Restrict the recorder's `submit` method to the designated coordinator account and
verify the effective permissions with the
[FISCO BCOS method-permission tools](https://fisco-bcos-doc.readthedocs.io/zh-cn/release-3/docs/operation_and_maintenance/console/console_commands.html#checkmethodauth).
The offline deployment plan does not configure or test these permissions.
Do not deploy the unmodified recorder to a group that allows arbitrary
accounts to submit records.

## Build the deployment files

From the repository root after installing Node dependencies:

```powershell
node examples/compile_contracts.cjs build/fisco --bytecode
python -I -B examples/plan_fisco_deploy.py build/fisco build/fisco-plan.json
mvn -f examples/fisco/pom.xml package dependency:copy-dependencies
$cp = "examples/fisco/target/classes;examples/fisco/target/dependency/*"
java -cp $cp DeployFromAbi --help
```

The plan check reports `FISCO_DEPLOY_PLAN_OK=3 ABI and bytecode pairs; no transactions`.
The help command does not open a network connection. On macOS/Linux, use
`:` instead of `;` in the Java classpath.

## Deploy the registry and round recorder

Supply your local SDK configuration, group and chain ID through
`ANCHOR_DEVNET_CONFIG`, `ANCHOR_DEVNET_GROUP`, and `ANCHOR_DEVNET_CHAIN_ID`.
The commands use precompiled ABI/bytecode and do not recompile in the console.

```powershell
java -cp $cp DeployFromAbi --devnet $env:ANCHOR_DEVNET_CONFIG $env:ANCHOR_DEVNET_GROUP $env:ANCHOR_DEVNET_CHAIN_ID build/fisco/AgentRegistry.abi.json build/fisco/AgentRegistry.bin
java -cp $cp DeployFromAbi --devnet $env:ANCHOR_DEVNET_CONFIG $env:ANCHOR_DEVNET_GROUP $env:ANCHOR_DEVNET_CHAIN_ID build/fisco/RoundRecordAnchor.abi.json build/fisco/RoundRecordAnchor.bin
```

Both take no constructor arguments. After a successful creation receipt and
runtime code readback the helper prints `DEVNET_DEPLOY_OK=<address>; nonempty runtime code`.
Keep the registry address if you will also deploy CapabilityAdmission.

## Optional: deploy CapabilityAdmission with a local test verifier

For a full test deployment, use a verifier generated from a compatible M1
test setup. From the repository root, where `ANCHOR_TEST_ZKEY` is the path to
that locally obtained, circuit-specific test zkey:

```powershell
npx --no-install snarkjs zkey export solidityverifier $env:ANCHOR_TEST_ZKEY build/fisco/LocalVerifier.sol
node examples/fisco/compile_local_verifier.cjs build/fisco/LocalVerifier.sol build/fisco
java -cp $cp DeployFromAbi --devnet $env:ANCHOR_DEVNET_CONFIG $env:ANCHOR_DEVNET_GROUP $env:ANCHOR_DEVNET_CHAIN_ID build/fisco/LocalVerifier.abi.json build/fisco/LocalVerifier.bin
```

The local compile check reports `LOCAL_VERIFIER_COMPILE_OK=33 public signals; no transactions`.
Set the verifier and registry addresses from this development group, and
provide the nonzero bytes32 circuit, verification-key, and setup identities
from your local test setup. Keep those values consistent with the policy
and statement used for later admission tests. They are identifiers, not
account keys. Pass them in the ABI constructor order:

```powershell
java -cp $cp DeployFromAbi --devnet $env:ANCHOR_DEVNET_CONFIG $env:ANCHOR_DEVNET_GROUP $env:ANCHOR_DEVNET_CHAIN_ID build/fisco/CapabilityAdmission.abi.json build/fisco/CapabilityAdmission.bin $env:ANCHOR_DEVNET_VERIFIER $env:ANCHOR_DEVNET_REGISTRY anchor-devnet $env:ANCHOR_TEST_CIRCUIT_HASH $env:ANCHOR_TEST_VK_HASH $env:ANCHOR_TEST_SETUP_HASH
```

After deployment, use a read-only ABI call to check `verifier()`,
`agentRegistry()`, `circuitHash()`, `vkHash()`, and
`setupArtifactIDHash()` against the values passed in. Keep the generated
verifier and test parameters out of commits. The local smoke builds and
offline plan checks are distinct from a live development-group receipt;
this release does not ship a deployment receipt or the original chain setup.
