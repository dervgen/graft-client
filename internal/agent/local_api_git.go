package agent

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/dervgen/solum/core/httpx"
)

func (s *LocalAPIServer) handleListGit(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"accounts": s.gitStore.List()})
}

func (s *LocalAPIServer) handleAddGit(w http.ResponseWriter, r *http.Request) {
	var in AddGitAccountInput
	if !decodeLocalJSON(w, r, &in) {
		return
	}
	sum, err := s.gitStore.Add(in)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_git_account", err.Error())
		return
	}
	if act := s.getActivity(); act != nil {
		if err := act.RecordOperation(OperationRecord{
			Event:  "git_account_add",
			Action: string(sum.Provider),
			Status: "ok",
		}); err != nil {
			slog.Warn("agent: failed to record git_account_add audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusCreated, sum)
}

func (s *LocalAPIServer) handleVerifyGit(w http.ResponseWriter, r *http.Request) {
	sum, err := s.gitStore.Verify(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, ErrGitAccountNotFound) {
			writeLocalAPIError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeLocalAPIError(w, http.StatusInternalServerError, "verify_failed", err.Error())
		return
	}
	if act := s.getActivity(); act != nil {
		status := "ok"
		if sum.Status != "verified" {
			status = "error"
		}
		if err := act.RecordOperation(OperationRecord{
			Event:   "git_account_verify",
			Action:  string(sum.Provider),
			Status:  status,
			IsError: status == "error",
		}); err != nil {
			slog.Warn("agent: failed to record git_account_verify audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusOK, sum)
}

func (s *LocalAPIServer) handleDeleteGit(w http.ResponseWriter, r *http.Request) {
	if err := s.gitStore.Delete(r.PathValue("id")); err != nil {
		if errors.Is(err, ErrGitAccountNotFound) {
			writeLocalAPIError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeLocalAPIError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	if act := s.getActivity(); act != nil {
		if err := act.RecordOperation(OperationRecord{
			Event:  "git_account_delete",
			Status: "ok",
		}); err != nil {
			slog.Warn("agent: failed to record git_account_delete audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
