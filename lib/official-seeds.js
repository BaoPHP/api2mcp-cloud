'use strict';

// 官方示例 Seed 定义：预置到市场，解决冷启动"空市场"问题。
// 选用稳定的免鉴权公开 API，安装后即可真实调用（headers 清空、生成新 Key）。
// spec 精简但结构完整（OpenAPI 3.0），只含只读 GET，符合默认只读策略。

module.exports = [
  {
    id: 'of-jsonplaceholder',
    slug: 'official-jsonplaceholder',
    name: 'JSONPlaceholder 示例数据',
    category: 'data',
    description: '免鉴权的假数据 API：文章、用户、评论、待办。适合学习 MCP 工具调用，安装后即可用。',
    baseUrl: 'https://jsonplaceholder.typicode.com',
    spec: {
      openapi: '3.0.0',
      info: { title: 'JSONPlaceholder', version: '1.0.0', description: 'Free fake API for testing and prototyping.' },
      servers: [{ url: 'https://jsonplaceholder.typicode.com' }],
      paths: {
        '/posts': {
          get: { operationId: 'listPosts', summary: '列出所有文章', responses: { 200: { description: '文章列表' } } }
        },
        '/posts/{id}': {
          get: {
            operationId: 'getPost', summary: '按 ID 获取文章',
            parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' }, description: '文章 ID' }],
            responses: { 200: { description: '单篇文章' } }
          }
        },
        '/users': {
          get: { operationId: 'listUsers', summary: '列出所有用户', responses: { 200: { description: '用户列表' } } }
        },
        '/users/{id}': {
          get: {
            operationId: 'getUser', summary: '按 ID 获取用户',
            parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' }, description: '用户 ID' }],
            responses: { 200: { description: '单个用户' } }
          }
        },
        '/comments': {
          get: {
            operationId: 'listComments', summary: '列出评论（可按 postId 过滤）',
            parameters: [{ name: 'postId', in: 'query', required: false, schema: { type: 'integer' }, description: '按文章 ID 过滤' }],
            responses: { 200: { description: '评论列表' } }
          }
        },
        '/todos': {
          get: {
            operationId: 'listTodos', summary: '列出待办（可按 userId 过滤）',
            parameters: [{ name: 'userId', in: 'query', required: false, schema: { type: 'integer' }, description: '按用户 ID 过滤' }],
            responses: { 200: { description: '待办列表' } }
          }
        }
      }
    }
  },
  {
    id: 'of-httpbin',
    slug: 'official-httpbin',
    name: 'httpbin 请求探针',
    category: 'dev',
    description: 'httpbin 公开探针：查看请求 IP、User-Agent、回显参数。验证 MCP 调用链路是否打通。',
    baseUrl: 'https://httpbin.org',
    spec: {
      openapi: '3.0.0',
      info: { title: 'httpbin', version: '1.0.0', description: 'HTTP request & response service.' },
      servers: [{ url: 'https://httpbin.org' }],
      paths: {
        '/ip': {
          get: { operationId: 'getIp', summary: '返回调用方 IP', responses: { 200: { description: 'IP 信息' } } }
        },
        '/user-agent': {
          get: { operationId: 'getUserAgent', summary: '返回 User-Agent', responses: { 200: { description: 'UA 信息' } } }
        },
        '/get': {
          get: {
            operationId: 'echoGet', summary: '回传 GET 查询参数',
            parameters: [{ name: 'q', in: 'query', required: false, schema: { type: 'string' }, description: '任意测试值' }],
            responses: { 200: { description: '回显请求信息' } }
          }
        },
        '/status/200': {
          get: { operationId: 'healthCheck', summary: '连通性检查（恒返回 200）', responses: { 200: { description: 'OK' } } }
        }
      }
    }
  },
  {
    id: 'of-dummyjson',
    slug: 'official-dummyjson',
    name: 'DummyJSON 商品数据',
    category: 'ecommerce',
    description: '免费假数据 API：商品、用户、购物车、分类。含搜索，适合演示带参数的 MCP 工具。',
    baseUrl: 'https://dummyjson.com',
    spec: {
      openapi: '3.0.0',
      info: { title: 'DummyJSON', version: '1.0.0', description: 'Free fake REST API.' },
      servers: [{ url: 'https://dummyjson.com' }],
      paths: {
        '/products': {
          get: {
            operationId: 'listProducts', summary: '列出商品（支持搜索与分页）',
            parameters: [
              { name: 'q', in: 'query', required: false, schema: { type: 'string' }, description: '搜索关键词' },
              { name: 'limit', in: 'query', required: false, schema: { type: 'integer' }, description: '每页数量' }
            ],
            responses: { 200: { description: '商品列表' } }
          }
        },
        '/products/{id}': {
          get: {
            operationId: 'getProduct', summary: '按 ID 获取商品',
            parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' }, description: '商品 ID' }],
            responses: { 200: { description: '单个商品' } }
          }
        },
        '/users': {
          get: { operationId: 'listUsers', summary: '列出用户', responses: { 200: { description: '用户列表' } } }
        },
        '/carts': {
          get: { operationId: 'listCarts', summary: '列出购物车', responses: { 200: { description: '购物车列表' } } }
        }
      }
    }
  }
];
