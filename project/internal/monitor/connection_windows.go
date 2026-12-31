package monitor

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"
)

const tcpTableOwnerPIDAll = 5

var getExtendedTCPTable = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

var tcpStates = map[uint32]string{2: StateListen, 3: StateConnecting, 5: StateEstablished}

// Connections 列出当前的监听端口和 TCP 连接。
func Connections() ([]Connection, error) {
	v4, err := tcpTable(syscall.AF_INET, 24, func(row []byte) (uint32, netip.AddrPort, netip.AddrPort, uint32) {
		return binary.LittleEndian.Uint32(row), addrPort(row[4:8], row[8:]), addrPort(row[12:16], row[16:]), binary.LittleEndian.Uint32(row[20:])
	})
	if err != nil {
		return nil, err
	}
	v6, err := tcpTable(syscall.AF_INET6, 56, func(row []byte) (uint32, netip.AddrPort, netip.AddrPort, uint32) {
		return binary.LittleEndian.Uint32(row[48:]), addrPort(row[:16], row[20:]), addrPort(row[24:40], row[44:]), binary.LittleEndian.Uint32(row[52:])
	})
	if err != nil {
		return nil, err
	}
	return append(v4, v6...), nil
}

// tcpTable 读取一张连接表。表的开头是 4 字节的行数，之后每行长度固定。
func tcpTable(family uintptr, rowSize int, parse func(row []byte) (state uint32, local, remote netip.AddrPort, pid uint32)) ([]Connection, error) {
	table := make([]byte, 64<<10)
	for {
		size := uint32(len(table))
		code, _, _ := getExtendedTCPTable.Call(uintptr(unsafe.Pointer(&table[0])), uintptr(unsafe.Pointer(&size)),
			0, family, tcpTableOwnerPIDAll, 0)
		if code == 0 {
			break
		}
		if syscall.Errno(code) != syscall.ERROR_INSUFFICIENT_BUFFER {
			return nil, fmt.Errorf("读取网络连接失败：%w", syscall.Errno(code))
		}
		table = make([]byte, size+8<<10) // 多留一些，两次调用之间可能新增连接
	}

	var list []Connection
	for i := range int(binary.LittleEndian.Uint32(table)) {
		state, local, remote, pid := parse(table[4+i*rowSize:][:rowSize])
		if name, ok := tcpStates[state]; ok {
			list = append(list, newConnection(name, local, remote, int(pid)))
		}
	}
	return list, nil
}

// addrPort 组合地址和端口，两者都按网络字节序存放。
func addrPort(addr, port []byte) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(addr)
	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(port))
}
