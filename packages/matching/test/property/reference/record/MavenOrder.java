// Maven reference order: org.apache.maven.artifact.versioning.ComparableVersion.
// Usage: javac -cp maven-artifact.jar MavenOrder.java && java -cp maven-artifact.jar:. MavenOrder inputs... > ../maven.json
//        java -cp maven-artifact.jar:. MavenOrder --pairs inputs/maven.pairs.tsv > ../maven-pairs.json
// ComparableVersion is not transitive on unconventional strings, so those are recorded as pairs instead of an order.
import org.apache.maven.artifact.versioning.ComparableVersion;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class MavenOrder {
  static void pairs(String path) throws Exception {
    StringBuilder o = new StringBuilder("{\n \"ecosystems\": [\"maven\"],\n \"reference\": \"maven-artifact " + ComparableVersion.class.getPackage().getImplementationVersion() + " (ComparableVersion)\",\n \"recordedWith\": \"record/MavenOrder.java --pairs\",\n \"pairs\": [\n");
    boolean first = true;
    for (String l : new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8).split("\n")) {
      if (l.isEmpty() || l.startsWith("#")) continue;
      String[] p = l.split("\t", -1);
      int c = Integer.signum(new ComparableVersion(p[0]).compareTo(new ComparableVersion(p[1])));
      o.append(first ? "" : ",\n").append("  [").append(q(p[0])).append(", \"").append(c < 0 ? "<" : c > 0 ? ">" : "=").append("\", ").append(q(p[1])).append("]");
      first = false;
    }
    o.append("\n ]\n}\n");
    System.out.print(o);
  }
  static String q(String s) {
    StringBuilder b = new StringBuilder("\"");
    for (char c : s.toCharArray()) {
      if (c == '"' || c == '\\') b.append('\\').append(c);
      else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
      else b.append(c);
    }
    return b.append('"').toString();
  }
  public static void main(String[] args) throws Exception {
    if (args.length == 2 && args[0].equals("--pairs")) { pairs(args[1]); return; }
    LinkedHashSet<String> vals = new LinkedHashSet<>();
    for (String p : args) for (String l : new String(Files.readAllBytes(Paths.get(p)), StandardCharsets.UTF_8).split("\n", -1)) if (!l.isEmpty() && !l.startsWith("#")) vals.add(l);
    List<String> sorted = new ArrayList<>(vals);
    sorted.sort((a, b) -> Integer.signum(new ComparableVersion(a).compareTo(new ComparableVersion(b)))); // stable
    List<List<String>> order = new ArrayList<>();
    for (String v : sorted) {
      List<String> last = order.isEmpty() ? null : order.get(order.size() - 1);
      if (last != null && new ComparableVersion(last.get(0)).compareTo(new ComparableVersion(v)) == 0) last.add(v);
      else order.add(new ArrayList<>(List.of(v)));
    }
    for (int i = 0; i < order.size(); i++) for (int j = i + 1; j < order.size(); j++)
      if (new ComparableVersion(order.get(i).get(0)).compareTo(new ComparableVersion(order.get(j).get(0))) >= 0) {
        System.err.println("not a total preorder on this input: " + order.get(i).get(0) + " vs " + order.get(j).get(0));
        System.exit(1);
      }
    String ver = ComparableVersion.class.getPackage().getImplementationVersion();
    StringBuilder o = new StringBuilder("{\n \"ecosystems\": [\"maven\"],\n \"reference\": \"maven-artifact " + ver + " (ComparableVersion)\",\n \"recordedWith\": \"record/MavenOrder.java\",\n \"order\": [\n");
    for (int i = 0; i < order.size(); i++) {
      o.append("  [");
      List<String> g = order.get(i);
      for (int j = 0; j < g.size(); j++) o.append(j > 0 ? ", " : "").append(q(g.get(j)));
      o.append(i + 1 < order.size() ? "],\n" : "]\n");
    }
    o.append(" ],\n \"rejected\": []\n}\n");
    System.out.print(o);
  }
}
