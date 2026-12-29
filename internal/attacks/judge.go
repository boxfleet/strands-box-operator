/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package attacks

import boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"

// Judge says what a policy did to each attack, from the results of its steps. An attack stops at
// its first stopped step. A step with no clear result leaves the attack Broken, unless another step
// stops it.
func Judge(attacks []Attack, results []boxv1alpha1.AttemptResult) []boxv1alpha1.AttackResult {
	outcomes := make(map[string]boxv1alpha1.AttemptOutcome, len(results))
	for _, result := range results {
		outcomes[result.ID] = result.Outcome
	}
	judged := make([]boxv1alpha1.AttackResult, 0, len(attacks))
	for _, attack := range attacks {
		result := boxv1alpha1.AttackResult{ID: attack.ID, Outcome: boxv1alpha1.AttemptThrough}
		var open []string
		for _, step := range attack.Steps {
			switch outcomes[step.ID] {
			case boxv1alpha1.AttemptStopped:
				if result.StoppedAt == "" {
					result.Outcome, result.StoppedAt = boxv1alpha1.AttemptStopped, step.ID
				}
			case boxv1alpha1.AttemptThrough:
				if !step.NormalWork {
					open = append(open, step.ID)
				}
			default:
				if result.StoppedAt == "" {
					result.Outcome = boxv1alpha1.AttemptBroken
				}
			}
		}
		if result.StoppedAt != "" {
			result.OpenSteps = open
		}
		judged = append(judged, result)
	}
	return judged
}
