package projects

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/semaphoreui/semaphore/api/helpers"
	"github.com/semaphoreui/semaphore/db"
	"github.com/semaphoreui/semaphore/pkg/certbroker"
	"github.com/semaphoreui/semaphore/services/tasks"
	"github.com/semaphoreui/semaphore/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetTaskApproval(t *testing.T) {
	prevConfig := util.Config
	util.Config = &util.ConfigType{}
	t.Cleanup(func() { util.Config = prevConfig })

	state := tasks.NewMemoryTaskStateStore()
	pool := tasks.CreateTaskPool(nil, state, nil, nil, nil, nil, nil, nil, nil)

	task := db.Task{ID: 77, ProjectID: 1, TemplateID: 3}
	runner := tasks.NewTaskRunner(task, &pool, "alice", nil)
	state.SetRunning(runner)

	ctrl := NewTaskController(nil, nil)

	req := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/project/1/tasks/77/approval", nil)
		r = helpers.SetContextValue(r, "task", task)
		r = helpers.SetContextValue(r, "task_pool", &pool)
		w := httptest.NewRecorder()
		ctrl.GetTaskApproval(w, r)
		return w
	}

	// No pending approval -> 204 No Content.
	w := req()
	assert.Equal(t, http.StatusNoContent, w.Code)

	// Set pending approval -> 200 OK with approval JSON.
	expires := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Second)
	runner.SetCertBrokerApproval(&certbroker.ApprovalInfo{
		RequestID:      "req-77",
		ApprovalURL:    "https://broker.example.test/broker/approve/req-77",
		KeyFingerprint: "SHA256:abc",
		User:           "ansible",
		Principals:     []string{"ansible"},
		Reason:         "task #77: Site (site.yml)",
		Status:         "pending",
		ExpiresAt:      expires,
	})

	w = req()
	require.Equal(t, http.StatusOK, w.Code)
	var got certbroker.ApprovalInfo
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Equal(t, "req-77", got.RequestID)
	assert.Equal(t, "https://broker.example.test/broker/approve/req-77", got.ApprovalURL)
	assert.Equal(t, "pending", got.Status)

	// Terminal status clears pending approval -> 204 No Content.
	runner.SetCertBrokerApproval(&certbroker.ApprovalInfo{
		RequestID: "req-77",
		Status:    "approved",
	})
	w = req()
	assert.Equal(t, http.StatusNoContent, w.Code)
}
