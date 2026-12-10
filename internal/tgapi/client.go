// Package tgapi provides a lightweight pure-Go Telegram Bot API client with test mocking.
package tgapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"time"
)

type InlineKeyboardButton struct {
	Text         string  `json:"text"`
	CallbackData string  `json:"callback_data,omitempty"`
	URL          string  `json:"url,omitempty"`
	WebApp       *WebApp `json:"web_app,omitempty"`
}

type WebApp struct {
	URL string `json:"url"`
}

type InlineKeyboardMarkup struct {
	InlineKeyboard [][]InlineKeyboardButton `json:"inline_keyboard"`
}

type ReplyKeyboardMarkup struct {
	Keyboard        [][]KeyboardButton `json:"keyboard"`
	ResizeKeyboard  bool               `json:"resize_keyboard,omitempty"`
	OneTimeKeyboard bool               `json:"one_time_keyboard,omitempty"`
}

type KeyboardButton struct {
	Text   string  `json:"text"`
	WebApp *WebApp `json:"web_app,omitempty"`
}

type WebhookInfo struct {
	URL                  string `json:"url"`
	HasCustomCertificate bool   `json:"has_custom_certificate"`
	PendingUpdateCount   int    `json:"pending_update_count"`
	LastErrorDate        int64  `json:"last_error_date,omitempty"`
	LastErrorMessage     string `json:"last_error_message,omitempty"`
	MaxConnections       int    `json:"max_connections,omitempty"`
}

type User struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name,omitempty"`
	Username  string `json:"username,omitempty"`
}

type Chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type PhotoSize struct {
	FileID string `json:"file_id"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

type Document struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name,omitempty"`
	MimeType string `json:"mime_type,omitempty"`
}

type Message struct {
	MessageID int         `json:"message_id"`
	From      *User       `json:"from,omitempty"`
	Chat      Chat        `json:"chat"`
	Date      int64       `json:"date"`
	Text      string      `json:"text,omitempty"`
	Caption   string      `json:"caption,omitempty"`
	Photo     []PhotoSize `json:"photo,omitempty"`
	Document  *Document   `json:"document,omitempty"`
}

type CallbackQuery struct {
	ID      string   `json:"id"`
	From    User     `json:"from"`
	Message *Message `json:"message,omitempty"`
	Data    string   `json:"data,omitempty"`
}

type Update struct {
	UpdateID      int64          `json:"update_id"`
	Message       *Message       `json:"message,omitempty"`
	CallbackQuery *CallbackQuery `json:"callback_query,omitempty"`
}

// SentRecord captures outbound calls in tests when MockHook is set.
type SentRecord struct {
	Method    string
	ChatID    int64
	Text      string
	ParseMode string
	FileName  string
	Markup    any
}

// Client talks to https://api.telegram.org/bot<TOKEN>/...
type Client struct {
	Token      string
	BaseURL    string
	HTTPClient *http.Client
	MockHook   func(rec SentRecord) error
	UpdateSink func(u Update)
}

func New(token string) *Client {
	return &Client{
		Token:   token,
		BaseURL: "https://api.telegram.org",
		HTTPClient: &http.Client{
			Timeout: 35 * time.Second,
		},
	}
}

func (c *Client) apiURL(method string) string {
	return fmt.Sprintf("%s/bot%s/%s", c.BaseURL, c.Token, method)
}

func (c *Client) CallJSON(ctx context.Context, method string, payload any, result any) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiURL(method), body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var env struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return err
	}
	if !env.OK {
		return fmt.Errorf("telegram %s: %s", method, env.Description)
	}
	if result != nil && len(env.Result) > 0 {
		return json.Unmarshal(env.Result, result)
	}
	return nil
}

type SendOptions struct {
	ParseMode             string
	ReplyMarkup           any
	DisableWebPagePreview bool
}

func (c *Client) SendMessage(chatID int64, text string, opts *SendOptions) (int, error) {
	pm := ""
	var rm any
	dis := false
	if opts != nil {
		pm = opts.ParseMode
		rm = opts.ReplyMarkup
		dis = opts.DisableWebPagePreview
	}
	if c.MockHook != nil {
		err := c.MockHook(SentRecord{Method: "sendMessage", ChatID: chatID, Text: text, ParseMode: pm, Markup: rm})
		return 1, err
	}
	payload := map[string]any{
		"chat_id": chatID,
		"text":    text,
	}
	if pm != "" {
		payload["parse_mode"] = pm
	}
	if rm != nil {
		payload["reply_markup"] = rm
	}
	if dis {
		payload["disable_web_page_preview"] = true
	}
	var msg Message
	err := c.CallJSON(context.Background(), "sendMessage", payload, &msg)
	return msg.MessageID, err
}

func (c *Client) EditMessageText(chatID int64, messageID int, text string, opts *SendOptions) error {
	pm := ""
	var rm any
	if opts != nil {
		pm = opts.ParseMode
		rm = opts.ReplyMarkup
	}
	if c.MockHook != nil {
		return c.MockHook(SentRecord{Method: "editMessageText", ChatID: chatID, Text: text, ParseMode: pm, Markup: rm})
	}
	payload := map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
		"text":       text,
	}
	if pm != "" {
		payload["parse_mode"] = pm
	}
	if rm != nil {
		payload["reply_markup"] = rm
	}
	return c.CallJSON(context.Background(), "editMessageText", payload, nil)
}

func (c *Client) AnswerCallbackQuery(callbackID, text string, showAlert bool) error {
	if c.MockHook != nil {
		return c.MockHook(SentRecord{Method: "answerCallbackQuery", Text: text, Markup: showAlert})
	}
	payload := map[string]any{
		"callback_query_id": callbackID,
		"show_alert":        showAlert,
	}
	if text != "" {
		payload["text"] = text
	}
	return c.CallJSON(context.Background(), "answerCallbackQuery", payload, nil)
}

func (c *Client) SendMediaBytes(method, fieldName string, chatID int64, fileName string, raw []byte, caption, parseMode string, markup any) error {
	if c.MockHook != nil {
		return c.MockHook(SentRecord{Method: method, ChatID: chatID, Text: caption, ParseMode: parseMode, FileName: fileName, Markup: markup})
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	if caption != "" {
		_ = mw.WriteField("caption", caption)
	}
	if parseMode != "" {
		_ = mw.WriteField("parse_mode", parseMode)
	}
	if markup != nil {
		rmBytes, _ := json.Marshal(markup)
		_ = mw.WriteField("reply_markup", string(rmBytes))
	}
	fw, err := mw.CreateFormFile(fieldName, fileName)
	if err != nil {
		return err
	}
	if _, err := fw.Write(raw); err != nil {
		return err
	}
	_ = mw.Close()

	req, err := http.NewRequest(http.MethodPost, c.apiURL(method), &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var env struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return err
	}
	if !env.OK {
		return fmt.Errorf("telegram %s: %s", method, env.Description)
	}
	return nil
}

func (c *Client) SendDocumentBytes(chatID int64, fileName string, raw []byte, caption, parseMode string, markup any) error {
	return c.SendMediaBytes("sendDocument", "document", chatID, fileName, raw, caption, parseMode, markup)
}

func (c *Client) SendPhotoBytes(chatID int64, fileName string, raw []byte, caption, parseMode string, markup any) error {
	return c.SendMediaBytes("sendPhoto", "photo", chatID, fileName, raw, caption, parseMode, markup)
}

func (c *Client) ForwardFileID(method, field string, chatID int64, fileID, caption, parseMode string, markup any) error {
	if c.MockHook != nil {
		return c.MockHook(SentRecord{Method: method, ChatID: chatID, Text: caption, ParseMode: parseMode, FileName: fileID, Markup: markup})
	}
	payload := map[string]any{
		"chat_id": chatID,
		field:     fileID,
	}
	if caption != "" {
		payload["caption"] = caption
	}
	if parseMode != "" {
		payload["parse_mode"] = parseMode
	}
	if markup != nil {
		payload["reply_markup"] = markup
	}
	return c.CallJSON(context.Background(), method, payload, nil)
}

func (c *Client) GetChatMemberStatus(chatID, userID int64) (string, error) {
	if c.MockHook != nil {
		return "member", nil
	}
	var res struct {
		Status string `json:"status"`
	}
	err := c.CallJSON(context.Background(), "getChatMember", map[string]any{
		"chat_id": chatID,
		"user_id": userID,
	}, &res)
	return res.Status, err
}

func (c *Client) GetWebhookInfo() (*WebhookInfo, error) {
	if c.MockHook != nil {
		return &WebhookInfo{}, nil
	}
	var info WebhookInfo
	if err := c.CallJSON(context.Background(), "getWebhookInfo", nil, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

func (c *Client) DeleteWebhook() error {
	if c.MockHook != nil {
		return nil
	}
	return c.CallJSON(context.Background(), "deleteWebhook", map[string]any{}, nil)
}

func (c *Client) SetWebhook(fullURL, secret string, maxConns int) (bool, error) {
	if c.MockHook != nil {
		return true, nil
	}
	payload := map[string]any{
		"url":             fullURL,
		"max_connections": maxConns,
	}
	if secret != "" {
		payload["secret_token"] = secret
	}
	var ok bool
	err := c.CallJSON(context.Background(), "setWebhook", payload, &ok)
	return ok, err
}

func (c *Client) GetUpdates(ctx context.Context, offset int64, timeoutSec int) ([]Update, error) {
	var ups []Update
	err := c.CallJSON(ctx, "getUpdates", map[string]any{
		"offset":  offset,
		"timeout": timeoutSec,
	}, &ups)
	return ups, err
}

func (c *Client) ProcessUpdate(u Update) {
	if c.UpdateSink != nil {
		c.UpdateSink(u)
	}
}

func (c *Client) EditMessageCaption(chatID int64, messageID int, caption string, opts *SendOptions) error {
	pm := ""
	var rm any
	if opts != nil {
		pm = opts.ParseMode
		rm = opts.ReplyMarkup
	}
	if c.MockHook != nil {
		return c.MockHook(SentRecord{Method: "editMessageCaption", ChatID: chatID, Text: caption, ParseMode: pm, Markup: rm})
	}
	payload := map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
		"caption":    caption,
	}
	if pm != "" {
		payload["parse_mode"] = pm
	}
	if rm != nil {
		payload["reply_markup"] = rm
	} else {
		payload["reply_markup"] = InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{}}
	}
	return c.CallJSON(context.Background(), "editMessageCaption", payload, nil)
}

func (c *Client) EditMessageReplyMarkup(chatID int64, messageID int, markup any) error {
	if c.MockHook != nil {
		return c.MockHook(SentRecord{Method: "editMessageReplyMarkup", ChatID: chatID, Markup: markup})
	}
	payload := map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
	}
	if markup != nil {
		payload["reply_markup"] = markup
	} else {
		payload["reply_markup"] = InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{}}
	}
	return c.CallJSON(context.Background(), "editMessageReplyMarkup", payload, nil)
}

func (c *Client) DeleteMessage(chatID int64, messageID int) error {
	if c.MockHook != nil {
		return nil
	}
	return c.CallJSON(context.Background(), "deleteMessage", map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
	}, nil)
}

func (c *Client) PinChatMessage(chatID int64, messageID int) error {
	if c.MockHook != nil {
		return nil
	}
	return c.CallJSON(context.Background(), "pinChatMessage", map[string]any{
		"chat_id":              chatID,
		"message_id":           messageID,
		"disable_notification": true,
	}, nil)
}

func (c *Client) SetChatMenuButton(chatID int64, text, webAppURL string) error {
	if c.MockHook != nil || webAppURL == "" {
		return nil
	}
	return c.CallJSON(context.Background(), "setChatMenuButton", map[string]any{
		"chat_id": chatID,
		"menu_button": map[string]any{
			"type":    "web_app",
			"text":    text,
			"web_app": map[string]any{"url": webAppURL},
		},
	}, nil)
}
