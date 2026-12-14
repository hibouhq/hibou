package forge

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/hibouhq/hibou/internal/delta"
)

// Package and general policy actions share the space left after the alerts.
// Store only enough rows for the inline list and one collapsed preview.
type reportRows struct {
	actions   []reportAction
	count     int
	inventory []packageRow
	total     int
}

type reportAction struct {
	reason string
	pkg    packageRow
}

func (a reportAction) description() string {
	c := a.pkg.change
	if c == nil {
		return a.reason
	}
	label := c.Name + "@" + c.Version
	switch {
	case a.pkg.rank == 0:
		return "Refused by policy · " + label
	case a.pkg.licenseDenied:
		return "License needs review · " + label
	case c.PolicyBreach:
		return "In cooldown · " + label
	default:
		return label
	}
}

// A package refusal or license issue takes precedence over a general
// gate reason. Enforced holds follow, ahead of advisory observations.
const (
	refusalPriority = iota
	gatePriority
	holdPriority
	criticalPriority
	highPriority
	advisoryHoldPriority
	warningPriority
	inventoryPriority
)

func (a reportAction) priority() int {
	if a.pkg.change == nil {
		return gatePriority
	}
	return a.pkg.priority()
}

func compareAction(a, b reportAction) int {
	if order := cmp.Compare(a.priority(), b.priority()); order != 0 {
		return order
	}
	if a.pkg.change == nil {
		return cmp.Compare(a.reason, b.reason)
	}
	return comparePackageDetails(a.pkg, b.pkg)
}

func (r *reportRows) add(a reportAction) {
	r.count++
	r.actions = keepBest(r.actions, a, 2*maxActions, compareAction)
}

func (r reportRows) writeActions(b *strings.Builder, scope reportScope, inline int, licenses *delta.LicenseSummary) {
	if r.count == 0 {
		return
	}
	b.WriteString("#### What needs attention\n\n")
	shown := 0
	write := func(limit int) {
		for shown < min(len(r.actions), limit) {
			a := r.actions[shown]
			var line string
			if a.pkg.change != nil {
				line = packageLine(a.pkg, scope.inventoryMismatch, scope.blobRoot, licenses)
			} else {
				line = "- " + reportCode(a.reason) + "\n"
			}
			// Leave room for closing tags, omission counts and inventory context.
			if b.Len()+len(line)+1536 > reportCoreBudget {
				break
			}
			b.WriteString(line)
			shown++
		}
	}
	write(inline)
	if more := r.count - shown; more > 0 {
		noun := "items"
		if more == 1 {
			noun = "item"
		}
		fmt.Fprintf(b, "\n<details><summary>%d more %s to review</summary>\n\n", more, noun)
		write(shown + maxActions)
		if omitted := r.count - shown; omitted > 0 {
			fmt.Fprintf(b, "- %d more in Hibou\n", omitted)
		}
		b.WriteString("\n</details>\n")
	}
	b.WriteString("\n")
}
