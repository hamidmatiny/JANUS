// Decoy: a project method's result passed as the algorithm is a run-time value, never an
// algorithm name. The call becomes an unresolved review item, not a finding.
import java.security.MessageDigest;

class ProjectFunctionDecoy {
    private String pickAlgorithm(String hint) { return hint.isEmpty() ? "SHA-256" : hint; }

    byte[] digest(String hint, byte[] data) throws Exception {
        return MessageDigest.getInstance(pickAlgorithm(hint)).digest(data);
    }
}
