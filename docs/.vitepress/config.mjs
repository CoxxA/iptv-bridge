import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'iptv-bridge',
  description: '通用跨平台 L2/L3 IPTV 专网接入网关与零知识机顶盒克隆器',
  base: '/iptv-bridge/',
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/iptv-bridge/logo.svg' }]
  ],
  themeConfig: {
    logo: '/logo.svg',
    nav: [
      { text: '快速开始', link: '/guide/quick-start' },
      { text: '单网口克隆', link: '/guide/cloning' },
      { text: '配合 rtp2httpd', link: '/guide/rtp2httpd' },
      { text: '架构解耦', link: '/guide/architecture' },
      { text: '运营商兼容矩阵', link: '/guide/isp-matrix' }
    ],
    sidebar: [
      {
        text: '上手指南',
        items: [
          { text: '30 秒快速开始', link: '/guide/quick-start' },
          { text: '接线拓扑指南（单网口 / VLAN）', link: '/guide/wiring' },
          { text: '零知识机顶盒克隆', link: '/guide/cloning' },
          { text: '联动 rtp2httpd / udpxy', link: '/guide/rtp2httpd' }
        ]
      },
      {
        text: '进阶与社区',
        items: [
          { text: '六层解耦架构与 API', link: '/guide/architecture' },
          { text: '全国运营商兼容矩阵', link: '/guide/isp-matrix' },
          { text: '故障排查与脱敏体检', link: '/guide/troubleshooting' }
        ]
      }
    ],
    socialLinks: [
      { icon: 'github', link: 'https://github.com/CoxxA/iptv-bridge' }
    ],
    footer: {
      message: 'Released under the MIT License.',
      copyright: 'Copyright © 2026 CoxxA'
    }
  }
})
