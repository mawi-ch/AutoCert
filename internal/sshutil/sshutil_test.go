package sshutil

import "testing"

func TestValidateRemoteCommand(t *testing.T) {
	allowed := []string{
		"sudo nginx -t",
		"nginx -t -c /etc/nginx/nginx.conf",
		"sudo nginx -s reload",
		"sudo apachectl configtest",
		"apache2ctl -t",
		"sudo apachectl graceful",
		"sudo systemctl reload apache2 || sudo systemctl reload httpd",
		"sudo haproxy -c -f /etc/haproxy/haproxy.cfg",
		"sudo systemctl reload nginx",
		"sudo systemctl reload-or-restart haproxy.service",
		"sudo service nginx reload",
	}
	for _, cmd := range allowed {
		if err := ValidateRemoteCommand(cmd); err != nil {
			t.Errorf("expected allowed command %q to pass, got %v", cmd, err)
		}
	}

	blocked := []string{
		"",
		"sudo nginx -t; id",
		"sudo nginx -t && curl http://evil.example",
		"sudo nginx -t | sh",
		"$(whoami)",
		"`id`",
		"sudo systemctl reload nginx\nid",
		"rm -rf /",
		"sudo nginx -t > /tmp/x",
		"sudo systemctl reload -evil",
		"nginx -t -c -evil",
		"haproxy -c -f -evil",
	}
	for _, cmd := range blocked {
		if err := ValidateRemoteCommand(cmd); err == nil {
			t.Errorf("expected dangerous command %q to be rejected", cmd)
		}
	}
}
