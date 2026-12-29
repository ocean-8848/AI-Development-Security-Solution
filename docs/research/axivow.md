# Axivow 源码对照与复用决策

> 调研快照，截至 2026-12-15，不再更新。

2026-12-15。根据[厂商文章](https://mp.weixin.qq.com/s/7a3hLGMHv9hgkcOgHIJE5Q)，从[官网](https://axivow.io)定位 UzJu/Axivow。浅克隆提交 6e0324a4b5f323dff24a2932f9e71321fadb1b3e，git ls-files 统计 3727 个跟踪文件，含测试和生成物。[根许可]( https://github.com/UzJu/Axivow/blob/6e0324a4b5f323dff24a2932f9e71321fadb1b3e/LICENSE )为 MIT。只静态抽查资产链路，未复制代码，未安装终端服务或实测产品。

## 哪些设计值得采用

| 企业问题 | 定位及代码证据 | ADSS 决策 |
|---|---|---|
| 是否看全 | [discovery.go](https://github.com/UzJu/Axivow/blob/6e0324a4b5f323dff24a2932f9e71321fadb1b3e/agent/internal/app/discovery.go) 的 discoverySnapshots、buildScopeResults 区分资产与盘点范围；[DiscoveryScope](https://github.com/UzJu/Axivow/blob/6e0324a4b5f323dff24a2932f9e71321fadb1b3e/backend/internal/inventory/discovery_scope.go) 记录每产品、每根目录结果，兼容旧空状态 | 首版按设备记录范围。新格式不将缺失状态当作完整。后续细化到客户端 |
| 断线后怎么办 | [snapshots.go](https://github.com/UzJu/Axivow/blob/6e0324a4b5f323dff24a2932f9e71321fadb1b3e/agent/internal/app/snapshots.go) 的 rememberSnapshot 按产品保留最新快照，resendSnapshots 重发 | 最新视图不能代替历史。在线版另存批次与来源时间，禁止旧批覆盖新批 |
| 同一 MCP 涉及哪些机器 | [mcp.go](https://github.com/UzJu/Axivow/blob/6e0324a4b5f323dff24a2932f9e71321fadb1b3e/backend/internal/inventory/mcp.go) 的 MCPServerFilter 支持产品、终端、资产过滤；MCPServerSummary 汇总跨设备结果 | 先建立按类型、名称、版本的反向索引。只代表同名候选，正式认定需要来源和摘要 |
| 大批量统计 | [inventory_rollup.go](https://github.com/UzJu/Axivow/blob/6e0324a4b5f323dff24a2932f9e71321fadb1b3e/backend/internal/app/inventory_rollup.go) 的 drainInventoryRollups 分批刷新汇总 | 小批离线计算，不提前引入异步投影。将来展示统计刷新时间 |

会话审计、阻断回执、模型上游识别、客户端兼容范围来自文章自述。上述代码没有验证这些功能的端到端效果。不要把配置地址当作实际流向，或把返回空列表当作已经卸载。

## ADSS 代码复用边界

- [K02](../../products/packages/endpoint-inventory/src/endpoint_inventory/service_discovery.py) 的 local_tools 检查配置目录存在性，report 分析日志。两者不能证明安装版本。增设离线批次入口，不上传本机路径，不把目录命中合并为设备活跃人数。
- [K03](../../products/packages/component-trust/src/component_trust/component_scan.py) 的 scan_path 与 scan_mcp_servers 需要组件内容或定义。后续由获授权的审查流程输出摘要和结论，不在台账服务执行外部组件。
- [K13](../../products/packages/configuration-checks/src/configuration_checks/workstation/managed_baseline.py) 的 drift 比较配置；[K30](../../products/packages/configuration-checks/src/configuration_checks/workstation/client_access.py) 的 check 检查本地设置。均不等于策略已执行，需单独的设备回执。
- [K16](../../products/packages/incident-response/src/incident_response/event_detection.py) 的 ingest 是受限事件导入；暂不接入未知事件。K01 负责审批，K04 管已登记制品。下一阶段由管理员将审批版本和证据引用关联到批次，不以员工自报替代授权。

## 采购或自研的验证门槛

先让现有终端管理、Axivow 试点和 ADSS 分析器使用同一套合成清单。对比授权范围、缺报识别、同名冲突、撤销后的重报和导出字段。独立核对真实支持的客户端版本。若现有平台能提供可信盘点结果，优先对接，不再部署第二套常驻服务。若不能提供覆盖状态或必须采集正文，则暂停接入。见[产品需求](../agent-security.md)。
