import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import org.fisco.bcos.sdk.v3.BcosSDK;
import org.fisco.bcos.sdk.v3.client.Client;
import org.fisco.bcos.sdk.v3.transaction.manager.TransactionProcessorFactory;

/** Deploy one compiled EVM contract to an explicitly selected development group. */
public final class DeployFromAbi {
    private static final String USAGE =
            "Usage: DeployFromAbi --devnet <sdk.toml> <group> <expected-chain-id> <abi> <bin> [constructor args...]";

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && "--help".equals(args[0])) {
            System.out.println(USAGE);
            return;
        }
        if (args.length < 6 || !"--devnet".equals(args[0])
                || args[2].isBlank() || args[3].isBlank()) {
            throw new IllegalArgumentException(USAGE);
        }
        String abi = Files.readString(Path.of(args[4]));
        String bin = Files.readString(Path.of(args[5])).strip();
        if (!abi.strip().startsWith("[") || !bin.matches("[0-9a-fA-F]+") || bin.length() % 2 != 0) {
            throw new IllegalArgumentException("Expected an ABI array and unprefixed even-length bytecode.");
        }
        List<String> constructor = Arrays.asList(Arrays.copyOfRange(args, 6, args.length));
        BcosSDK sdk = BcosSDK.build(args[1]);
        try {
            Client client = sdk.getClient(args[2]);
            if (!args[2].equals(client.getGroup()) || !args[3].equals(client.getChainId())
                    || client.isWASM()) {
                throw new IllegalStateException("The configured group or chain ID differs, or this is not an EVM group.");
            }
            var tx = TransactionProcessorFactory.createAssembleTransactionProcessor(
                    client, client.getCryptoSuite().getCryptoKeyPair());
            var response = tx.deployAndGetResponseWithStringParams(abi, bin, constructor, "");
            var receipt = response.getTransactionReceipt();
            if (response.getReturnCode() != 0 || receipt == null || !receipt.isStatusOK()) {
                throw new IllegalStateException("Deployment receipt did not confirm success; inspect it before retrying.");
            }
            String address = response.getContractAddress();
            if (address == null || !address.matches("(?i)0x[0-9a-f]{40}")
                    || !hasCode(client.getCode(address).getCode())) {
                throw new IllegalStateException("Deployment receipt succeeded but runtime code readback did not match expectations.");
            }
            System.out.println("DEVNET_DEPLOY_OK=" + address + "; nonempty runtime code");
        } finally {
            sdk.stopAll();
        }
        System.exit(0);
    }

    private static boolean hasCode(String code) {
        if (code == null || !code.matches("(?i)(?:0x)?[0-9a-f]+")) return false;
        String hex = code.replaceFirst("(?i)^0x", "");
        return !hex.matches("0+");
    }
}
