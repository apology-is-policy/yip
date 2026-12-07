package main

import "time"

// The roster shows which Extensions were recently in contact, as the earlier
// Switchboard did from the presence beat of its hooks. A PBX Extension has no
// hooks, so the PBX itself notes when an Extension's session last asked for
// something. Waiting for deliveries and the checks a listener makes by itself
// are not contact: an idle assistant with a connected listener stays quiet.
//
// The record is in memory only. After a PBX restart everybody is quiet until
// they next act, which is also what is true.

const pbxContactWindow = 3 * time.Minute

func pbxContactOp(op string) bool {
	switch op {
	case "check", "deliveries", "watch-deliveries", "bay_offers":
		return false
	}
	return true
}

func (p *pbxService) touch(line, ext, op string) {
	if pbxContactOp(op) {
		p.contacts.Store(line+"\x00"+ext, time.Now())
	}
}

func (p *pbxService) recentContact(line, ext string) bool {
	at, ok := p.contacts.Load(line + "\x00" + ext)
	return ok && time.Since(at.(time.Time)) < pbxContactWindow
}
