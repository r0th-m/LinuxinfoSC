//go:build !linux && !darwin

package volatile

// 非 Linux / 非 macOS 平台 stub
// Linux: 走 *_linux.go 全功能实现
// macOS: 走 *_darwin.go 实现 (M6.1, process/persistence/triggerable 完整; network limited)
// 其他 (FreeBSD/Solaris/Windows): 走本 stub, 仅保证编译通过

func CollectProcesses() ([]Process, []string) {
	return nil, []string{"L2 process: 当前平台未实现 (仅 Linux + macOS)"}
}
func CollectConnections() ([]Connection, []string) {
	return nil, []string{"L2 network: 当前平台未实现 (仅 Linux + macOS limited)"}
}
func CollectPersistence() (PersistenceData, []string) {
	return PersistenceData{}, []string{"L2 persistence: 当前平台未实现 (仅 Linux + macOS)"}
}
func DeriveTriggerable(_ PersistenceData, _ []Process) []TriggerItem {
	return nil
}
