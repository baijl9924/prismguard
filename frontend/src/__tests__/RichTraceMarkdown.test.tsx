import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import {
  RichTraceMarkdown,
  getSafeHttpUrl,
  stripStrayBoldMarkers,
} from '../components/RichTraceMarkdown'

describe('RichTraceMarkdown security, syntax & trace rendering', () => {
  it('blocks unsafe XSS URL schemes (javascript:, data:, vbscript:) and renders inert text', () => {
    expect(getSafeHttpUrl('javascript:alert(1)')).toBeNull()
    expect(getSafeHttpUrl('JAVASCRIPT:void(0)')).toBeNull()
    expect(getSafeHttpUrl('data:text/html,<script>alert(1)</script>')).toBeNull()
    expect(getSafeHttpUrl('vbscript:msgbox(1)')).toBeNull()
    expect(getSafeHttpUrl('https://example.com/safe')).toBe('https://example.com/safe')

    const md =
      '点击 [恶意链接](javascript:alert(1)) 或 [数据载荷](data:text/html,evil) 以及 [官网](https://example.com/docs)。'
    const { container } = render(<RichTraceMarkdown text={md} />)

    const links = container.querySelectorAll('a')
    expect(links).toHaveLength(1)
    expect(links[0]).toHaveAttribute('href', 'https://example.com/docs')
    expect(container.textContent).toContain('恶意链接')
    expect(container.textContent).toContain('数据载荷')
    expect(container.innerHTML).not.toContain('javascript:')
  })

  it('preserves arithmetic exponentiation like 2**10 while cleaning stray streaming bold markers', () => {
    expect(stripStrayBoldMarkers('计算 2**10 = 1024 且 (a+b)**2 = c**2')).toBe(
      '计算 2**10 = 1024 且 (a+b)**2 = c**2',
    )
    expect(stripStrayBoldMarkers('2 ** 10 同样保留')).toBe('2 ** 10 同样保留')
    expect(stripStrayBoldMarkers('**未闭合流式标题')).toBe('未闭合流式标题')

    const md = '幂运算 2**10 = 1024，且 **正常加粗** 与 x**2 均正确渲染。'
    const { container } = render(<RichTraceMarkdown text={md} />)
    expect(container.textContent).toContain('2**10 = 1024')
    expect(container.textContent).toContain('x**2')
    const strong = container.querySelector('strong')
    expect(strong?.textContent).toBe('正常加粗')
  })

  it('renders parenthesized URLs without truncation', () => {
    const url = 'https://en.wikipedia.org/wiki/Silicon_(chemistry)'
    const md = `参考资料：([维基百科](${url}))。`
    const { container } = render(<RichTraceMarkdown text={md} />)
    const link = container.querySelector('a')
    expect(link).not.toBeNull()
    expect(link).toHaveAttribute('href', url)
    expect(link?.textContent).toBe('维基百科')
  })

  it('supports headings H1 through H6, tables, fenced code blocks, and nested lists', () => {
    const md = [
      '# 一级标题',
      '##### 五级标题',
      '###### 六级标题',
      '',
      '| 指标 | 数值 |',
      '| :--- | ---: |',
      '| 毛利额 | 20亿元 |',
      '',
      '```python',
      'val = 2**10',
      'print(val)',
      '```',
      '',
      '- 外层条目',
      '  - 嵌套子条目 A',
      '    - 深层子条目 B',
    ].join('\n')

    const { container } = render(<RichTraceMarkdown text={md} />)
    expect(container.querySelector('h1')?.textContent).toBe('一级标题')
    expect(container.querySelector('h5')?.textContent).toBe('五级标题')
    expect(container.querySelector('h6')?.textContent).toBe('六级标题')

    // Table
    expect(container.querySelectorAll('table th')).toHaveLength(2)
    expect(container.querySelector('table td')?.textContent).toBe('毛利额')

    // Code block preserves 2**10
    expect(container.querySelector('pre code')?.textContent).toContain('val = 2**10')

    // Semantic nested <ul> with progressive indentation
    const listItems = container.querySelectorAll('ul > li')
    expect(listItems).toHaveLength(3)
    expect((listItems[1] as HTMLElement).style.paddingLeft).toBe('16px')
    expect((listItems[2] as HTMLElement).style.paddingLeft).toBe('32px')
  })

  it('highlights restored trace tokens with keyboard-accessible tooltips', () => {
    render(
      <RichTraceMarkdown
        text="客户慕尼黑星耀能源的毛利额为20亿元。"
        traces={[
          {
            kind: 'entity',
            cloaked_text: '北欧极光能源',
            restored_text: '慕尼黑星耀能源',
            factor: null,
            formula: '北欧极光能源 → 慕尼黑星耀能源',
          },
        ]}
      />,
    )
    expect(screen.getByText('慕尼黑星耀能源')).toBeInTheDocument()
    expect(screen.getByRole('tooltip')).toHaveTextContent('北欧极光能源 → 慕尼黑星耀能源')
  })
})
