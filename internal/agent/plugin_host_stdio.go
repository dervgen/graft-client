package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

func (p *pluginProcess) stderrTail() string {
	if p.stderr == nil {
		return ""
	}
	txt := p.stderr.String()
	if p.redactor != nil {
		txt = p.redactor.RedactString(txt)
	}
	return txt
}

func (p *pluginProcess) rpcNotify(method string, params any) error {
	if p.closed.Load() {
		return errors.New("plugin_host: plugin closed")
	}
	p.rpcMu.Lock()
	defer p.rpcMu.Unlock()
	if p.closed.Load() {
		return errors.New("plugin_host: plugin closed")
	}
	msg, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return err
	}
	_, err = p.stdin.Write(append(msg, '\n'))
	return err
}

func (p *pluginProcess) rpcCall(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if p.closed.Load() {
		return nil, errors.New("plugin_host: plugin closed")
	}
	id := p.nextID.Add(1)
	reqBytes, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}

	p.rpcMu.Lock()
	defer p.rpcMu.Unlock()
	if p.closed.Load() {
		return nil, errors.New("plugin_host: plugin closed")
	}
	if _, err := p.stdin.Write(append(reqBytes, '\n')); err != nil {
		return nil, err
	}

	type readResult struct {
		err    error
		result json.RawMessage
	}
	resCh := make(chan readResult, 1)
	go func() {
		for frames := 0; frames < maxPluginRPCFrames; frames++ {
			line, rErr := readLineBounded(p.stdout, maxPluginLineBytes)
			if rErr != nil {
				resCh <- readResult{err: rErr}
				return
			}
			var env struct {
				ID    *int64 `json:"id"`
				Error *struct {
					Message string `json:"message"`
					Code    int    `json:"code"`
				} `json:"error"`
				Method string          `json:"method"`
				Result json.RawMessage `json:"result"`
			}
			if err := json.Unmarshal(line, &env); err != nil {
				resCh <- readResult{err: err}
				return
			}
			// Skip interleaved server-to-client notifications (no id).
			if env.ID == nil {
				continue
			}
			if *env.ID != id {
				continue
			}
			if env.Error != nil {
				resCh <- readResult{err: fmt.Errorf("rpc error %d: %s", env.Error.Code, env.Error.Message)}
				return
			}
			resCh <- readResult{result: env.Result}
			return
		}
		resCh <- readResult{err: errors.New("plugin_host: exceeded max interleaved RPC notifications")}
	}()

	select {
	case <-ctx.Done():
		_ = p.close()
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-resCh:
			timer.Stop()
		case <-timer.C:
		}
		return nil, ctx.Err()
	case rr := <-resCh:
		return rr.result, rr.err
	}
}

func readLineBounded(r *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		if len(out)+len(frag) > limit {
			return nil, errors.New("plugin_host: response line exceeds 4 MiB limit")
		}
		out = append(out, frag...)
		if !isPrefix {
			return out, nil
		}
	}
}

// close terminates the subprocess without acquiring rpcMu so active RPC waiters unblock immediately.
func (p *pluginProcess) close() error {
	if !p.closed.CompareAndSwap(false, true) {
		<-p.waitDone
		return nil
	}
	_ = p.stdin.Close()
	if p.cancel != nil {
		p.cancel()
	}
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	select {
	case <-p.waitDone:
	case <-time.After(3 * time.Second):
	}
	return nil
}
