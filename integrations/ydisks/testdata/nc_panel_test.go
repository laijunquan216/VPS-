package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	chat "xianyu-go/internal/application/chat"
	items "xianyu-go/internal/application/items"
	orders "xianyu-go/internal/application/orders"
)

// ncPanelShop 仅替代外部平台操作，查询订单仍走 Ydisks 的临时数据库。
type ncPanelShop struct {
	OrdersPort
	ChatPort
	// session 和 messages 只包含虚构的会话和往来记录。
	session  chat.Session
	messages []chat.Message
	// qty 和 dates 是现货商品与预订商品的模拟平台库存。
	qty   int
	dates []items.StockSKU
	// sent 和 shipped 统计实际到达模拟平台的请求次数。
	confirmed        map[string]bool
	sent, shipped    int
	quantity, amount string
	guide            bool
}

// RefreshSingle 返回模拟平台的即时订单详情。
func (p *ncPanelShop) RefreshSingle(context.Context, int64, string) (orders.SingleRefreshResult, error) {
	return orders.SingleRefreshResult{Success: true, Detail: orders.RefreshDetail{Quantity: p.quantity, Amount: p.amount, OrderStatus: "pending_ship"}}, nil
}

// ManualShip 确保回执只改变发货状态且不会重复发卡。
func (p *ncPanelShop) ManualShip(_ context.Context, r orders.ManualShipRequest) (orders.ManualShipResult, error) {
	p.shipped++
	if p.confirmed == nil {
		p.confirmed = make(map[string]bool)
	}
	if r.NC == nil || r.ShipMode != "status_only" || len(r.OrderIDs) != 1 || (r.OrderIDs[0] != "001" && r.OrderIDs[0] != "003" && r.OrderIDs[0] != "004") || p.confirmed[r.OrderIDs[0]] || p.sent != 3 {
		return orders.ManualShipResult{}, orders.ErrNCReview
	}
	p.confirmed[r.OrderIDs[0]] = true
	return orders.ManualShipResult{Results: []orders.ManualShipItemResult{{OrderID: r.OrderIDs[0], Status: "succeeded", Success: true}}}, nil
}

// GetStock 允许读取两个测试商品。
func (p *ncPanelShop) GetStock(_ context.Context, _ int64, shop, item string) (items.StockSnapshot, error) {
	if shop == "acc1" && item == "item1" {
		return items.StockSnapshot{ItemID: item, Quantity: p.qty}, nil
	}
	if shop == "acc1" && item == "dates" {
		return items.StockSnapshot{ItemID: item, MultiSpec: true, SKUs: p.dates}, nil
	}
	return items.StockSnapshot{}, errors.New("未知商品")
}

// UpdateStock 核对库存变化以及过期日期的移除和新档期的创建。
func (p *ncPanelShop) UpdateStock(_ context.Context, _ int64, shop, item string, u items.StockUpdate) (items.StockUpdateOutcome, error) {
	// plan 是经真实 HTTP 解析后的档期变更。
	plan := u.Catalog
	switch {
	case shop == "acc1" && item == "item1" && u.ExpectedQuantity == p.qty && u.Quantity == 1:
		p.qty = 1
	case shop == "acc1" && item == "dates" && plan != nil && len(plan.Add) == 1 && plan.Add[0].Value == "NC·2027-01-26" && *plan.Add[0].Quantity == 1 && len(plan.Remove) == 1 && plan.Remove[0] == "a":
		p.dates[0].Key = "new"
		p.dates[0].SpecValue = plan.Add[0].Value
		p.dates[0].Quantity = 1
	default:
		return items.StockUpdateOutcome{}, errors.New("意外的库存写入")
	}
	return items.StockUpdateOutcome{ItemID: item, CookiePersisted: true}, nil
}

// SendingAvailable 只开启进程内模拟发送。
func (p *ncPanelShop) SendingAvailable() bool { return true }

// ListSessionPage 返回固定卖家会话。
func (p *ncPanelShop) ListSessionPage(context.Context, int64, string, *chat.SessionCursor, int) (chat.SessionPage, error) {
	return chat.SessionPage{Sessions: []chat.Session{p.session}}, nil
}

// AttachHandoffs 保留场景指定的接管状态。
func (p *ncPanelShop) AttachHandoffs(context.Context, []chat.Session) error { return nil }

// FindSession 返回订单对应会话。
func (p *ncPanelShop) FindSession(context.Context, int64, string, string) (chat.Session, error) {
	return p.session, nil
}

// RefreshHistory 不访问外部消息服务。
func (p *ncPanelShop) RefreshHistory(context.Context, string, string, int64, int, chat.Session) (chat.HistoryPage, error) {
	return chat.HistoryPage{Session: p.session, Messages: p.messages}, nil
}

// RequestSessionIdentity 禁止向平台查询身份。
func (p *ncPanelShop) RequestSessionIdentity(chat.Session) {}

// SendText 模拟买家回复邮箱和二次确认，拒绝在聊天内发送机器信息。
func (p *ncPanelShop) SendText(_ context.Context, in chat.OutgoingInput) (*chat.Message, error) {
	p.sent++
	// 教程仅作文字提醒。发货回执和其他聊天均不得附带外链。
	lower := strings.ToLower(in.Text)
	if strings.Contains(lower, "://") || strings.Contains(lower, "www.") || strings.Contains(lower, "ljq216.de") {
		return nil, chat.ErrSend
	}
	if p.sent == 3 && p.guide && !strings.Contains(in.Text, "后续会提供使用教程。") {
		return nil, chat.ErrSend
	}
	if p.session.LastMessageAt > 0 && (!strings.Contains(in.Text, "现货") || !strings.Contains(in.Text, "72.00") || !strings.Contains(in.Text, "RS1000")) {
		return nil, chat.ErrSend
	}
	if in.Session.ChatID != "demo" || in.Session.PeerUserID != "u1" || in.Session.ItemID != "item1" || strings.Contains(in.Text, "192.0.2.") || strings.Contains(in.Text, "secret-password") {
		return nil, chat.ErrSend
	}
	// out 记录本次无网络发送结果。
	out := chat.Message{AccountID: "acc1", ChatID: "demo", ID: int64(p.sent * 2), Direction: "outgoing", Status: "sent", MessageType: "text", Content: in.Text}
	p.messages = append(p.messages, out)
	// tail 和 ok 定位模板里需要买家回复的部分。
	if _, tail, ok := strings.Cut(in.Text, "「"); ok {
		// text 截取本次订单专属的回复口令。
		text, _, _ := strings.Cut(tail, "」")
		p.messages = append(p.messages, chat.Message{AccountID: "acc1", ChatID: "demo", SenderID: "u1", ID: out.ID + 1, Direction: "incoming", Status: "received", MessageType: "text", Content: strings.ReplaceAll(text, "你的邮箱地址", "demo@example.invalid")})
	}
	return &out, nil
}

// TestNCPanelHTTP 仅由 NC 的测试脚本通过 Go overlay 注入，不编入生产程序。
func TestNCPanelHTTP(t *testing.T) {
	for _, scenario := range []string{"success", "failure", "price", "handoff", "assistant", "renewal", "multi", "split"} {
		t.Run(scenario, func(t *testing.T) {
			// srv、store 和 cleanup 使用独立 SQLite 与无账号运行时的测试服务器。
			srv, store, cleanup := newTestServer(t)
			defer cleanup()
			// p 只替代会向平台发出请求的端口与模拟买家。
			p := &ncPanelShop{OrdersPort: srv.applications.orders, ChatPort: srv.applications.chat, qty: 3,
				session: chat.Session{AccountID: "acc1", AccountRole: "seller", ChatID: "demo", PeerUserID: "u1", BuyerUserID: "u1", RoleItemID: "item1", ItemID: "item1", Handoff: &chat.Handoff{Explicit: scenario == "handoff", Paused: scenario == "handoff"}},
				dates:   []items.StockSKU{{Key: "a", SpecName: "起租日期", SpecValue: "NC·2026-12-01", PriceCents: 7200}, {Key: "b", SpecName: "起租日期", SpecValue: "NC·2026-12-02", PriceCents: 7200}}}
			if scenario == "assistant" {
				p.session.LastMessageAt = 1798430400001
				p.session.LastMessage = "现在有货吗？"
				p.messages = []chat.Message{{ID: 1, AccountID: "acc1", ChatID: "demo", SenderID: "u1", Direction: "incoming", Status: "received", MessageType: "text", Content: p.session.LastMessage, SentAt: p.session.LastMessageAt}}
			}
			srv.applications.orders, srv.applications.chat, srv.applications.itemStock = p, p, p
			// amount 控制成交价异常场景。
			amount, quantity := "72", "1"
			if scenario == "multi" {
				amount, quantity = "144", "2"
			}
			p.quantity, p.amount = quantity, amount
			p.guide = scenario == "multi" || scenario == "split"
			if scenario == "split" {
				if _, err := store.DB.ExecContext(t.Context(), `INSERT INTO orders(order_id,item_id,buyer_id,order_status,cookie_id,chat_id,quantity,amount,created_at) VALUES('004','item1','u1','pending_ship','acc1','demo','1','72','2026-12-28 04:00:00'),('003','item1','u1','pending_ship','acc1','demo','1','72','2026-12-28 04:00:00')`); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "price" {
				amount = "72.01"
			}
			// err 表示测试订单写入或账号准备失败。
			if _, err := store.DB.ExecContext(t.Context(), `UPDATE cookies SET auto_confirm=1,auto_consign=1 WHERE id='acc1'`); err != nil {
				t.Fatal(err)
			}
			if _, err := store.DB.ExecContext(t.Context(), `INSERT INTO orders(order_id,item_id,buyer_id,order_status,cookie_id,chat_id,quantity,amount,created_at) VALUES('001','item1','u1','pending_ship','acc1','demo',?,?,'2026-12-28 04:00:00')`, quantity, amount); err != nil {
				t.Fatal(err)
			}
			if scenario == "renewal" {
				if _, err := store.DB.ExecContext(t.Context(), `INSERT INTO orders(order_id,item_id,buyer_id,order_status,cookie_id,chat_id,quantity,amount,created_at) VALUES('002','renew','u1','pending_ship','acc1','demo','1','72','2026-12-28 04:00:00')`); err != nil {
					t.Fatal(err)
				}
			}
			// h、cookie 仅在进程内签发短期测试令牌。
			h := srv.Router()
			cookie := loginHelper(t, h)
			// rr 和 token 承载临时令牌，不打印令牌或放入命令参数。
			rr := libraryRequest(t, h, cookie, http.MethodPost, "/api/v1/access-tokens", "application/json", []byte(`{"name":"nc-test","scopes":["orders:read","chat:read","chat:send","items:read","items:manage","nc:specs","nc:consign"],"expires_in_days":1,"write_limit_per_hour":50}`))
			var token apiAccessTokenCreatedResponse
			if json.Unmarshal(rr.Body.Bytes(), &token) != nil || token.Token == "" {
				t.Fatal(rr.Code)
			}
			// ts 只监听本机，由被测 NC 客户端直连。
			ts := httptest.NewServer(h)
			defer ts.Close()
			// cmd 通过标准输入接收临时凭据，进程结束时回收。
			cmd := exec.CommandContext(t.Context(), os.Getenv("NC_TEST_PYTHON"), os.Getenv("NC_TEST_DRIVER"), scenario, ts.URL)
			cmd.Stdin = strings.NewReader(token.Token)
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err := cmd.Run(); err != nil {
				t.Fatal(err)
			}
			ts.Close()
			if p.qty != 1 || p.dates[0].Key != "new" {
				t.Fatal("库存或档期未同步")
			}
			// want 是各场景应触发的聊天次数和平台确认次数。
			want := map[string][2]int{"success": {3, 1}, "failure": {2, 0}, "price": {0, 0}, "handoff": {0, 0}, "assistant": {1, 0}, "renewal": {3, 1}, "multi": {3, 1}, "split": {3, 3}}
			if [2]int{p.sent, p.shipped} != want[scenario] {
				t.Fatalf("消息 %d，发货 %d", p.sent, p.shipped)
			}
		})
	}
}
