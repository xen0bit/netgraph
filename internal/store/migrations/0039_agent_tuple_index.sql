-- A program's filter (process:device/name) looks a connection's socket up by
-- both ends; a busy server shares one remote end across a million sockets, so
-- the local port has to be in the index too. It replaces the remote-end index,
-- whose prefix it keeps.
DROP INDEX IF EXISTS agent_connections_remote;
CREATE INDEX agent_connections_tuple ON agent_connections (remote_ip, remote_port, local_port, last_seen);
