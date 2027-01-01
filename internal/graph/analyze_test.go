package graph

import (
	"testing"
)

func TestAnalyzeWorkflowContentWritePermsElevateRisk(t *testing.T) {
	g := NewIdentityGraph()
	wf := &IdentityNode{ID: "wf-1", Name: "wf", Type: NodeTypeGitHubWorkflow, Risk: RiskMedium}
	g.AddNode(wf)

	content := `
permissions: write-all
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        env:
          DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
`
	NewGitHubGraphBuilder(nil).analyzeWorkflowContent(content, wf, g)
	if wf.Risk != RiskHigh {
		t.Errorf("write-all workflow must be elevated to high, got %s", wf.Risk)
	}
	found := false
	for _, e := range g.Edges {
		if e.From == "wf-1" && e.Relation == RelationUsesSecret {
			found = true
		}
	}
	if !found {
		t.Errorf("secret env reference must create uses_secret edge")
	}
}

func TestAnalyzeWorkflowContentInvalidYAMLNoPanic(t *testing.T) {
	g := NewIdentityGraph()
	wf := &IdentityNode{ID: "wf-1", Risk: RiskMedium}
	NewGitHubGraphBuilder(nil).analyzeWorkflowContent("{{{ not yaml", wf, g)
	if wf.Risk != RiskMedium {
		t.Errorf("unparseable content must not change risk")
	}
}

func TestAnalyzeWorkflowContentReadOnlyPerms(t *testing.T) {
	g := NewIdentityGraph()
	wf := &IdentityNode{ID: "wf-1", Risk: RiskMedium}
	content := `
permissions:
  contents: read
jobs:
  build:
    steps: []
`
	NewGitHubGraphBuilder(nil).analyzeWorkflowContent(content, wf, g)
	if wf.Risk == RiskHigh {
		t.Errorf("read-only permissions must not elevate risk")
	}
}
