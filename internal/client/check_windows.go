package client

import (
	"lazywolf/internal/folderhelper"
	"lazywolf/internal/servicecheck"
)

func enableServiceChecks(c *folderhelper.Config) { c.QueryService = servicecheck.Query }
