package tools

import (
	"strings"
	"testing"
)

func TestPRN_BusyTaskMessageRoDepDirection(t *testing.T) {
	// Forward conflict: wsA runs task mounting wsB as ro_dep; caller asks for wsB.
	holder := &commandTask{wsID: "wsA", sourceWSID: "wsA", roDeps: []string{"wsB"}}
	fwdMsg := busyTaskMessage("wsB", "task_1", holder)
	if !strings.Contains(fwdMsg, `mounted as an active ro_dep`) || !strings.Contains(fwdMsg, `workspace_id="wsA"`) {
		t.Fatalf("unexpected forward busyTaskMessage: %s", fwdMsg)
	}

	// Reverse conflict: wsB runs primary task; caller on wsA requests wsB as ro_dep.
	primary := &commandTask{wsID: "wsB", sourceWSID: "wsB"}
	revMsg := busyTaskMessage("wsA", "task_2", primary)
	if !strings.Contains(revMsg, `requested ro_dep "wsB"`) || !strings.Contains(revMsg, `workspace_id="wsB"`) {
		t.Fatalf("unexpected reverse busyTaskMessage: %s", revMsg)
	}
}
