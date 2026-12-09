package api

import (
	"context"
	"regexp"
	"time"
)

// oidArcPattern 是 AIC 的格式校验（GB/T 44AC OID 串：点分数字弧段）。
var oidArcPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// ValidAICFormat 校验 AIC 字符串：非空、≤64、OID 点分数字弧段（仅格式——
// 段级结构校验是 agent 身份登记/远端身份服务端的领域规则，DESIGN-EIAM
// §4.8）。local 与远端两实现共用同一执法。
func ValidAICFormat(aic string) bool {
	return aic != "" && len(aic) <= 64 && oidArcPattern.MatchString(aic)
}

// 机器身份（service-account）与智能体身份码（AIC）登记的契约
// （DESIGN-EIAM §2.7/§4.8）。

const (
	// MachineStatus* 是 service-account 状态机：active ⇄ suspended；
	// active|suspended → retired（终态，不可逆）。
	MachineStatusActive    = "active"
	MachineStatusSuspended = "suspended"
	MachineStatusRetired   = "retired" // 终态

	// AICStatus* 是智能体身份码状态机（对齐远端服务端的登记表语义）：
	// pending → registered | rejected；registered → suspended；
	// pending|suspended → registered（Resume）；任意非终态 → revoked（终态）。
	AICStatusPending    = "pending"
	AICStatusRegistered = "registered"
	AICStatusRejected   = "rejected"
	AICStatusSuspended  = "suspended"
	AICStatusRevoked    = "revoked" // 终态

	// AICType* 是 AIC 类型：ontology 本体（L9=0）/ entity 实体（指向本体）。
	AICTypeOntology = "ontology"
	AICTypeEntity   = "entity"
)

// Machine 是 local service-account（远端身份服务端 M2M 应用的 kit 对应物）。client_id 是
// 外部自然键（UUID-Only 契约的外部自然键例外条款，同 clientId/kid/providerUserId）。
type Machine struct {
	ID          string         `json:"id"`
	ClientID    string         `json:"client_id"`
	DisplayName string         `json:"display_name"`
	Status      string         `json:"status"`
	Tier        string         `json:"tier,omitempty"` // 机器主体通常持 enterprise 层
	Attributes  map[string]any `json:"attributes,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// AgentIdentity 是智能体身份码（AIC）登记行。AIC 是 GB/T 44AC 系列 OID 串
// （外部自然键）；段级结构校验（L1~L8 一致、L9=0/≠0、issuer 取 L6 段缺省）是
// agent 身份登记服务端/远端身份服务端的领域规则，kit 只做格式校验（§4.8 设计裁剪）。
type AgentIdentity struct {
	ID           string     `json:"id"`
	MachineID    string     `json:"machine_id"` // OAuth2 载体（iam_machines 行）
	AIC          string     `json:"aic"`
	AICType      string     `json:"aic_type"`
	AICStatus    string     `json:"aic_status"`
	OntologyAIC  string     `json:"ontology_aic,omitempty"` // entity 指向本体（仅要求非空）
	AICIssuer    string     `json:"aic_issuer,omitempty"`   // agent 身份登记服务端标识（原样存储，不推导）
	Source       string     `json:"source"`                 // manual | registry
	RegisteredAt *time.Time `json:"registered_at,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// MachineStore 是 service-account 存储。secret 只存 bcrypt 摘要，明文仅
// RegisterMachine/RotateMachineSecret 返回一次。
type MachineStore interface {
	Create(ctx context.Context, m *Machine, secretHash string) error // client_id 冲突 → ErrConflict
	GetByClientID(ctx context.Context, clientID string) (*Machine, error)
	GetSecretHash(ctx context.Context, clientID string) (string, error)
	UpdateSecret(ctx context.Context, clientID, secretHash string) error
	// SetStatus 状态机迁移（active ⇄ suspended；active|suspended → retired）；
	// 非法迁移 → ErrBadRequest（§4.8）。
	SetStatus(ctx context.Context, clientID, status string) error
	List(ctx context.Context) ([]*Machine, error)
}

// AgentIdentityStore 是 AIC 登记存储。
type AgentIdentityStore interface {
	Create(ctx context.Context, a *AgentIdentity) error // aic 冲突 → ErrConflict
	GetByAIC(ctx context.Context, aic string) (*AgentIdentity, error)
	// SetStatus 状态机迁移（§4.8 迁移表）；非法迁移 → ErrBadRequest。
	// 进入 registered 时 RegisteredAt 为空则补 now；进入 revoked 时置 RevokedAt。
	SetStatus(ctx context.Context, aic, status string) error
	ListByMachine(ctx context.Context, machineID string) ([]*AgentIdentity, error)
}

// MachineRequest 是建 service-account 请求：ClientID 空 = 服务端生成
// （agent- 前缀）；secret 服务端生成，明文只在响应出现一次。
type MachineRequest struct {
	ClientID    string         `json:"client_id,omitempty"`
	DisplayName string         `json:"display_name"`
	Tier        string         `json:"tier,omitempty"`
	Attributes  map[string]any `json:"attributes,omitempty"`
}

// MachineCredentials 是 RegisterMachine 响应：machine + 一次性明文 secret
// （服务端只存 bcrypt 摘要；再次获取只能 Rotate）。
type MachineCredentials struct {
	Machine      *Machine `json:"machine"`
	ClientSecret string   `json:"client_secret"`
}

// MachineLoginRequest 是 client_credentials 语义的机器登录：ClientID/
// ClientSecret 任一错误 → 401（不泄露存在性）；Tier 缺省取 machine 行的 tier。
type MachineLoginRequest struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Tier         string `json:"tier,omitempty"`
}

// AgentRequest 是 AIC 登记请求。Status 缺省 registered（对接 agent 身份登记服务端审核流可传
// pending）；Source 缺省 manual。kit 只做格式校验：OID 串、≤64、entity 必带
// 非空 ontology_aic、aic_type ∈ {ontology, entity}、status ∈ 五态。
type AgentRequest struct {
	MachineID   string `json:"machine_id"`
	AIC         string `json:"aic"`                    // ≤64，OID 串（仅格式校验）
	AICType     string `json:"aic_type"`               // ontology | entity
	OntologyAIC string `json:"ontology_aic,omitempty"` // entity 必填非空（不校验码段结构）
	AICIssuer   string `json:"aic_issuer,omitempty"`   // 原样存储，不推导
	Source      string `json:"source,omitempty"`       // 缺省 manual
	Status      string `json:"status,omitempty"`       // 缺省 registered
}
