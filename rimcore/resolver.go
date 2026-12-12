package rimcore

import (
	"fmt"

	commonv1 "buf.build/gen/go/rimdesk/common/protocolbuffers/go/rimdesk/common/v1"
	"github.com/beego/beego/v2/core/logs"
)

// ResourceResolver maps a Connect procedure to the domain, resource and action
// of its permission annotation. rimaudit uses it to label audit records;
// permission checks use NewPermissionAuthZ.
type ResourceResolver interface {
	Resolve(procedure string) (domain, resource, action string, err error)
}

type authZResolver struct {
	permissions map[string]*commonv1.Permission
	loggR       *logs.BeeLogger
}

// NewAuthZResolver returns a resolver over a generated Permissions map.
func NewAuthZResolver(permissions map[string]*commonv1.Permission, logger *logs.BeeLogger) ResourceResolver {
	return &authZResolver{permissions: permissions, loggR: logger}
}

func (a authZResolver) Resolve(procedure string) (domain, resource, action string, err error) {
	p, ok := a.permissions[procedure]
	if !ok {
		return "", "", "", fmt.Errorf("permission not found for procedure: %s", procedure)
	}
	return p.GetDomain(), p.GetResource(), p.GetAction(), nil
}
