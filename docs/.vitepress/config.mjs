// SPDX-License-Identifier: GPL-3.0-or-later
import { defineConfig } from 'vitepress'

export default defineConfig({
  lang: 'zh-CN',
  title: 'HomeNetwork-Toolkit',
  description: '面向 OpenWrt 家庭路由器的声明式 OpenClash / Mihomo 运维工具',
  base: '/HomeNetwork-Toolkit/',
  cleanUrls: true,

  // VitePress 1 uses the URL in its HMR callback. Vite 6 resolves the module ID.
  vite: {
    resolve: { alias: { '/@localSearchIndex': '@localSearchIndex' } }
  },

  themeConfig: {
    search: {
      provider: 'local',
      options: {
        translations: {
          button: { buttonText: '搜索文档', buttonAriaLabel: '搜索文档' },
          modal: {
            noResultsText: '未找到相关内容',
            resetButtonTitle: '清除查询',
            footer: { selectText: '选择', navigateText: '切换', closeText: '关闭' }
          }
        }
      }
    },

    nav: [
      { text: '首页', link: '/' },
      { text: '快速上手', link: '/getting-started' },
      { text: '控制台', link: '/homenet-web' },
      { text: 'VPS 节点', link: '/vps-nodes' },
      { text: '排障', link: '/troubleshooting' },
      { text: 'Releases', link: 'https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest' }
    ],

    sidebar: [
      {
        text: '快速开始',
        items: [
          { text: '安装与快速上手', link: '/getting-started' },
          { text: '初始化 OpenClash 环境', link: '/bootstrap-openclash' }
        ]
      },
      {
        text: '控制台与运维',
        items: [
          { text: '独立控制台 homenet-web', link: '/homenet-web' },
          { text: '代理内核：正式版与 Smart', link: '/core-choice' },
          { text: '故障排查与诊断', link: '/troubleshooting' }
        ]
      },
      {
        text: 'VPS 节点与证书',
        items: [
          { text: 'VPS 统一节点管理', link: '/vps-nodes' },
          { text: 'Nezha 同步与导出格式', link: '/nezha-export' },
          { text: 'VLESS + WS + TLS', link: '/vless-ws-tls' },
          { text: '自有域名证书自动续期', link: '/acme-renew' },
          { text: '自定义 CA 指纹', link: '/ca-fingerprint' }
        ]
      },
      {
        text: '参考与历史',
        items: [
          { text: '旧版迁移与恢复', link: '/legacy-migration' },
          { text: '历史记录与边界说明', link: '/ROADMAP' }
        ]
      }
    ],

    socialLinks: [
      { icon: 'github', link: 'https://github.com/nbsean/HomeNetwork-Toolkit' }
    ],

    outline: {
      label: '本页目录',
      level: [2, 3]
    },

    docFooter: {
      prev: '上一篇',
      next: '下一篇'
    },

    footer: {
      message: '基于 GPL-3.0-or-later 许可发布 · 第三方声明见仓库 THIRD_PARTY_NOTICES.md',
      copyright: 'HomeNetwork-Toolkit'
    }
  }
})
