package local

// 机器身份（service-account）与 Agent（AIC 登记）的引擎面（DESIGN-EIAM
// §2.7/§4.8）。装配（WithMachines）才激活；未装配方法面 501，登录/验签的
// 人类路径不受影响（机器会话只可能由 LoginMachine 签发，未装配时无签发面）。

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"

	"golang.org/x/crypto/bcrypt"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// randomHex 生成 n 字节随机数的 hex 文本（2n 字符）。crypto/rand 不可用属
// 运行环境致命错误，与 api.NewUUID 同款 panic 口径。
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("iam: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// generateSecret 生成一次性 client_secret 明文（32 字节 → 64 hex 字符，
// 高熵免节流：LoginMachine 不走标识失败计数——爆破面在 2^256，计数只会
// 被用来 DoS 合法 client）。
func generateSecret() string { return randomHex(32) }

// RegisterMachine 建 service-account（§4.8）：ClientID 空 = 服务端生成
// （agent- 前缀 + 随机段）；secret 只存 bcrypt 摘要，明文仅本次返回。
func (e *Engine) RegisterMachine(ctx context.Context, req *api.MachineRequest) (*api.MachineCredentials, error) {
	if e.machines == nil {
		return nil, e.eiamDisabled()
	}
	if req == nil {
		return nil, api.ErrBadRequest
	}
	clientID := req.ClientID
	if clientID == "" {
		clientID = "agent-" + randomHex(8)
	}
	secret := generateSecret()
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), e.cfg.BcryptCost)
	if err != nil {
		return nil, err
	}
	m := &api.Machine{ID: api.NewUUID(), ClientID: clientID, DisplayName: req.DisplayName,
		Status: api.MachineStatusActive, Tier: req.Tier, Attributes: req.Attributes}
	if err := e.machines.Create(ctx, m, string(hash)); err != nil {
		return nil, err // client_id 冲突 → ErrConflict（查→插归一 + 唯一索引兜底）
	}
	return &api.MachineCredentials{Machine: m, ClientSecret: secret}, nil
}

// RotateMachineSecret 轮换 secret（旧 secret 立即失效；既有会话不吊销——
// 会话执法走 machine 状态面 retire 的批量作废与 Verify 的状态断流）。
func (e *Engine) RotateMachineSecret(ctx context.Context, clientID string) (string, error) {
	if e.machines == nil {
		return "", e.eiamDisabled()
	}
	if clientID == "" {
		return "", api.ErrBadRequest
	}
	if _, err := e.machines.GetByClientID(ctx, clientID); err != nil {
		return "", err // 404
	}
	secret := generateSecret()
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), e.cfg.BcryptCost)
	if err != nil {
		return "", err
	}
	if err := e.machines.UpdateSecret(ctx, clientID, string(hash)); err != nil {
		return "", err
	}
	return secret, nil
}

// SetMachineStatus 状态机迁移（校验在 store.SetStatus，非法迁移 → 400）；
// retired（终态）同批作废该机器全部 opaque 会话（jwt 模式无吊销，靠 Verify
// 的 machine 状态断流，§4.5 文档化差异的自然延伸）。
func (e *Engine) SetMachineStatus(ctx context.Context, clientID, status string) error {
	if e.machines == nil {
		return e.eiamDisabled()
	}
	if clientID == "" {
		return api.ErrBadRequest
	}
	m, err := e.machines.GetByClientID(ctx, clientID)
	if err != nil {
		return err // 404
	}
	if err := e.machines.SetStatus(ctx, clientID, status); err != nil {
		return err
	}
	if status == api.MachineStatusRetired {
		// 能力通道断言（IdentityTierStore 同款先例）：issuer 支持按主体批量
		// 吊销时执行（OpaqueIssuer → DeleteByIdentity；JWTIssuer 无吊销恒 nil）。
		// 会话主体键 = client_id（LoginMachine 的 subject 口径，与 Verify 分流
		// 的寻址键一致）。
		if rev, ok := e.issuer.(interface {
			RevokeByIdentity(context.Context, string) error
		}); ok {
			return rev.RevokeByIdentity(ctx, m.ClientID)
		}
	}
	return nil
}

// LoginMachine client_credentials 语义（§4.8 顺序定死）：client_id 未命中 →
// 401；bcrypt 比对失败 → 401（与未命中同码，不泄露存在性）；status 非
// active → 403；挂有 agent 登记行且 aic_status != registered → 403
// fail-closed（无登记行的普通 service-account 放行）。签发会话
// Principal.PrincipalType=machine、subject=client_id（Verify 分流的寻址键），
// Tier=req.Tier（缺省 machine 行的 tier）；无租户上下文（service-account
// 无 membership），DataScope 恒空（= all）。主体类型升级（对齐 Kotlin
// PrincipalType.AGENT）：挂有登记行且全部 registered 时签发
// PrincipalType=agent——机器语义的带登记变体，Verify 分流/执法与 machine
// 同款，消费方按 ptype=agent 做 agent 专属策略/审计。
func (e *Engine) LoginMachine(ctx context.Context, req *api.MachineLoginRequest) (*api.Session, error) {
	if e.machines == nil {
		return nil, e.eiamDisabled()
	}
	if req == nil || req.ClientID == "" || req.ClientSecret == "" {
		return nil, api.ErrBadRequest
	}
	m, err := e.machines.GetByClientID(ctx, req.ClientID)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return nil, api.ErrUnauthorized
		}
		return nil, err
	}
	hash, err := e.machines.GetSecretHash(ctx, req.ClientID)
	if err != nil {
		return nil, api.ErrUnauthorized
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.ClientSecret)) != nil {
		return nil, api.ErrUnauthorized
	}
	if m.Status != api.MachineStatusActive {
		return nil, api.ErrForbidden
	}
	ptype := api.PrincipalTypeMachine
	if e.agents != nil {
		rows, err := e.agents.ListByMachine(ctx, m.ID)
		if err != nil {
			return nil, err
		}
		for _, a := range rows {
			if a.AICStatus != api.AICStatusRegistered {
				return nil, api.ErrForbidden // fail-closed：任一登记行非 registered
			}
		}
		if len(rows) > 0 {
			ptype = api.PrincipalTypeAgent // 挂 active 登记行：升级 agent
		}
	}
	tier := req.Tier
	if tier == "" {
		tier = m.Tier
	}
	ident := api.Identity{ID: m.ClientID, Identifier: m.ClientID,
		DisplayName: m.DisplayName, Status: api.StatusNormal, Attributes: m.Attributes}
	codes, err := e.resolvePermissions(ctx, &api.Record{Identity: ident})
	if err != nil {
		return nil, err // 权限事实源 fail-closed：不冻结空码集进会话
	}
	principal := &api.Principal{Identity: ident, PermissionCodes: codes,
		Tier: tier, PrincipalType: ptype}
	token, exp, err := e.issuer.Issue(ctx, principal, e.now())
	if err != nil {
		return nil, err
	}
	return &api.Session{Token: token, ExpiresAt: exp, Principal: principal}, nil
}

// RegisterAgent 登记 AIC（§4.8 只做格式校验；缺省 registered/manual；
// 对接 agent 身份登记服务端审核流传 pending）。kit 不校验 machine_id 存在性（MachineStore
// 契约无按 ID 读；悬空登记行惰性无害——登录门只扫真实机器的登记行，见
// DESIGN-EIAM §8 批次四裁决）。aic 冲突 → ErrConflict。
func (e *Engine) RegisterAgent(ctx context.Context, req *api.AgentRequest) (*api.AgentIdentity, error) {
	if e.agents == nil {
		return nil, e.eiamDisabled()
	}
	if req == nil || req.MachineID == "" {
		return nil, api.ErrBadRequest
	}
	if !api.ValidAICFormat(req.AIC) {
		return nil, api.ErrBadRequest
	}
	switch req.AICType {
	case api.AICTypeOntology:
		// 本体行不指向任何本体（entity 才有指向语义）。
		if req.OntologyAIC != "" {
			return nil, api.ErrBadRequest
		}
	case api.AICTypeEntity:
		if !api.ValidAICFormat(req.OntologyAIC) {
			return nil, api.ErrBadRequest // entity 必带非空且格式合法的 ontology_aic
		}
	default:
		return nil, api.ErrBadRequest
	}
	status := req.Status
	if status == "" {
		status = api.AICStatusRegistered
	}
	switch status {
	case api.AICStatusPending, api.AICStatusRegistered, api.AICStatusRejected,
		api.AICStatusSuspended, api.AICStatusRevoked:
	default:
		return nil, api.ErrBadRequest
	}
	source := req.Source
	if source == "" {
		source = "manual"
	}
	a := &api.AgentIdentity{ID: api.NewUUID(), MachineID: req.MachineID, AIC: req.AIC,
		AICType: req.AICType, AICStatus: status, OntologyAIC: req.OntologyAIC,
		AICIssuer: req.AICIssuer, Source: source}
	if status == api.AICStatusRegistered {
		now := e.now().UTC()
		a.RegisteredAt = &now
	}
	if err := e.agents.Create(ctx, a); err != nil {
		return nil, err
	}
	return a, nil
}

// GetAgentByAIC 按 AIC 精确查（外部自然键）；不存在 → 404。
func (e *Engine) GetAgentByAIC(ctx context.Context, aic string) (*api.AgentIdentity, error) {
	if e.agents == nil {
		return nil, e.eiamDisabled()
	}
	if aic == "" {
		return nil, api.ErrBadRequest
	}
	return e.agents.GetByAIC(ctx, aic)
}

// SuspendAgent registered → suspended（ListByMachine 登录门随之下闸）。
func (e *Engine) SuspendAgent(ctx context.Context, aic string) (*api.AgentIdentity, error) {
	return e.transitionAgent(ctx, aic, api.AICStatusSuspended)
}

// ResumeAgent pending|suspended → registered（首次进入 registered 补登记时刻）。
func (e *Engine) ResumeAgent(ctx context.Context, aic string) (*api.AgentIdentity, error) {
	return e.transitionAgent(ctx, aic, api.AICStatusRegistered)
}

// RevokeAgent → revoked（终态，不可逆；同名 aic 不可复用，唯一索引拦截）。
func (e *Engine) RevokeAgent(ctx context.Context, aic string) (*api.AgentIdentity, error) {
	return e.transitionAgent(ctx, aic, api.AICStatusRevoked)
}

// transitionAgent 状态机迁移统一体：store.SetStatus 校验迁移合法性（非法 →
// 400，不存在 → 404），成功后取回最新行。
func (e *Engine) transitionAgent(ctx context.Context, aic, target string) (*api.AgentIdentity, error) {
	if e.agents == nil {
		return nil, e.eiamDisabled()
	}
	if aic == "" {
		return nil, api.ErrBadRequest
	}
	if err := e.agents.SetStatus(ctx, aic, target); err != nil {
		return nil, err
	}
	return e.agents.GetByAIC(ctx, aic)
}

// verifyMachine 是 Verify 的机器会话分支（machine 与 agent 同款执法，差异
// 只在签发侧的 ptype 升级）：machine 行不存在（已删）或机器面未装配 → 401
// （fail-closed，不泄露存在性）；status 非 active → 403（suspended/retired
// 即时断流）；Principal 从 machine 行填充（Identifier/DisplayName/Attributes），
// 权限码 opaque 已冻结、jwt 现解析（subject 即 client_id，宿主 resolver/
// registry 可按 client_id 配置机器权限；事实源故障上抛不回填空集）。
func (e *Engine) verifyMachine(ctx context.Context, p *api.Principal) (*api.Principal, error) {
	if e.machines == nil {
		return nil, api.ErrUnauthorized
	}
	m, err := e.machines.GetByClientID(ctx, p.ID)
	if err != nil {
		return nil, api.ErrUnauthorized
	}
	if m.Status != api.MachineStatusActive {
		return nil, api.ErrForbidden
	}
	p.Identity = api.Identity{ID: m.ClientID, Identifier: m.ClientID,
		DisplayName: m.DisplayName, Status: api.StatusNormal, Attributes: m.Attributes}
	if p.PermissionCodes == nil {
		codes, err := e.resolvePermissions(ctx, &api.Record{Identity: p.Identity})
		if err != nil {
			return nil, err // 权限事实源 fail-closed：不回填空集
		}
		p.PermissionCodes = codes
	}
	return p, nil
}
