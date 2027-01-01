package graph

import (
	"strings"
	"testing"
)

func node(id string, risk RiskLevel, typ NodeType) *IdentityNode {
	return &IdentityNode{ID: id, Name: id, Type: typ, Provider: "github", Risk: risk}
}

func buildChainGraph() *IdentityGraph {
	// workflow -> secret -> role -> resource
	g := NewIdentityGraph()
	g.AddNode(node("wf", RiskMedium, NodeTypeGitHubWorkflow))
	g.AddNode(node("secret", RiskHigh, NodeTypeGitHubSecret))
	g.AddNode(node("role", RiskHigh, NodeTypeAWSRole))
	g.AddNode(node("db", RiskCritical, NodeTypeAWSResource))
	g.AddEdge("wf", "secret", RelationUsesSecret, "env")
	g.AddEdge("secret", "role", RelationCanAssume, "")
	g.AddEdge("role", "db", RelationCanWrite, "")
	return g
}

func TestBlastRadiusReachesTransitiveNodes(t *testing.T) {
	g := buildChainGraph()
	res := g.BlastRadius("wf")
	if len(res.ReachableNodes) != 3 {
		t.Errorf("expected 3 reachable nodes, got %d", len(res.ReachableNodes))
	}
	if res.MaxDepth != 3 {
		t.Errorf("expected max depth 3, got %d", res.MaxDepth)
	}
	if res.CriticalNodesReached != 3 {
		t.Errorf("expected 3 critical/high nodes, got %d", res.CriticalNodesReached)
	}
	if len(res.CriticalPath) == 0 {
		t.Errorf("expected a critical path")
	}
	if res.RiskScore <= 0 {
		t.Errorf("expected positive risk score")
	}
}

func TestBlastRadiusIsolatedNode(t *testing.T) {
	g := NewIdentityGraph()
	g.AddNode(node("lonely", RiskLow, NodeTypeGitHubWorkflow))
	res := g.BlastRadius("lonely")
	if len(res.ReachableNodes) != 0 {
		t.Errorf("isolated node must have empty blast radius")
	}
	if res.RiskScore != 0 {
		t.Errorf("empty blast radius must score 0, got %f", res.RiskScore)
	}
}

func TestBlastRadiusTerminatesOnCycles(t *testing.T) {
	g := NewIdentityGraph()
	g.AddNode(node("a", RiskHigh, NodeTypeGitHubWorkflow))
	g.AddNode(node("b", RiskHigh, NodeTypeGitHubWorkflow))
	g.AddEdge("a", "b", RelationCanTrigger, "")
	g.AddEdge("b", "a", RelationCanTrigger, "")
	res := g.BlastRadius("a")
	if len(res.ReachableNodes) != 1 {
		t.Errorf("cycle must not loop forever or double-count; got %d reachable", len(res.ReachableNodes))
	}
}

func TestBlastRadiusRiskScoreCapped(t *testing.T) {
	g := NewIdentityGraph()
	g.AddNode(node("start", RiskLow, NodeTypeGitHubWorkflow))
	for i := 0; i < 30; i++ {
		id := strings.Repeat("x", 1) + strings.TrimSpace(strings.ReplaceAll(strings.Repeat("a", i+2), " ", ""))
		g.AddNode(node(id, RiskCritical, NodeTypeGitHubSecret))
		g.AddEdge("start", id, RelationUsesSecret, "")
	}
	res := g.BlastRadius("start")
	if res.RiskScore > 10 {
		t.Errorf("risk score must cap at 10, got %f", res.RiskScore)
	}
}

func TestFindAllPaths(t *testing.T) {
	g := NewIdentityGraph()
	for _, id := range []string{"a", "b", "c", "d"} {
		g.AddNode(node(id, RiskLow, NodeTypeGitHubWorkflow))
	}
	g.AddEdge("a", "b", RelationCanAccess, "")
	g.AddEdge("b", "d", RelationCanAccess, "")
	g.AddEdge("a", "c", RelationCanAccess, "")
	g.AddEdge("c", "d", RelationCanAccess, "")

	paths := g.FindAllPaths("a", "d", 5)
	if len(paths) != 2 {
		t.Errorf("expected 2 paths a->b->d and a->c->d, got %d: %v", len(paths), paths)
	}
}

func TestFindAllPathsRespectsMaxDepth(t *testing.T) {
	g := NewIdentityGraph()
	for _, id := range []string{"a", "b", "c"} {
		g.AddNode(node(id, RiskLow, NodeTypeGitHubWorkflow))
	}
	g.AddEdge("a", "b", RelationCanAccess, "")
	g.AddEdge("b", "c", RelationCanAccess, "")
	if paths := g.FindAllPaths("a", "c", 1); len(paths) != 0 {
		t.Errorf("depth limit 1 must not reach depth-2 target")
	}
	if paths := g.FindAllPaths("a", "c", 2); len(paths) != 1 {
		t.Errorf("depth limit 2 must reach depth-2 target")
	}
}

func TestGetHighRiskPaths(t *testing.T) {
	g := buildChainGraph()
	results := g.GetHighRiskPaths()
	if len(results) == 0 {
		t.Fatal("expected high risk paths from workflow entry point")
	}
	for _, r := range results {
		if r.EntryPoint != "wf" {
			t.Errorf("unexpected entry point %s", r.EntryPoint)
		}
		if r.HopCount < 1 {
			t.Errorf("hop count must be positive")
		}
	}
	// sorted ascending by hop count
	for i := 1; i < len(results); i++ {
		if results[i].HopCount < results[i-1].HopCount {
			t.Errorf("results must be sorted by hop count")
		}
	}
}

func TestGetHighRiskPathsEmptyGraph(t *testing.T) {
	g := NewIdentityGraph()
	if res := g.GetHighRiskPaths(); len(res) != 0 {
		t.Errorf("empty graph must produce no paths")
	}
}

func TestToDOTContainsNodesAndEdges(t *testing.T) {
	g := buildChainGraph()
	dot := g.ToDOT()
	for _, want := range []string{"digraph", "\"wf\"", "\"db\"", "uses_secret", "can_write"} {
		if !strings.Contains(dot, want) {
			t.Errorf("DOT output missing %q", want)
		}
	}
}

func TestToMermaidContainsNodesAndEdges(t *testing.T) {
	g := buildChainGraph()
	m := g.ToMermaid()
	for _, want := range []string{"graph LR", "wf", "db", "uses_secret", "classDef critical"} {
		if !strings.Contains(m, want) {
			t.Errorf("mermaid output missing %q", want)
		}
	}
}

func TestAddNodeGeneratesIDWhenEmpty(t *testing.T) {
	g := NewIdentityGraph()
	n := &IdentityNode{Name: "x", Type: NodeTypeGitHubSecret, Provider: "github"}
	g.AddNode(n)
	if n.ID == "" {
		t.Errorf("empty ID must be generated")
	}
	if g.Nodes[n.ID] != n {
		t.Errorf("node must be retrievable by generated ID")
	}
}
