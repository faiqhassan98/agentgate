import { render, screen } from '@testing-library/react';
import { SchemaFieldRenderer } from '@/components/detail/SchemaFieldRenderer';

const schema = {
  properties: {
    name: { type: 'string', description: 'Resource name' },
    count: { type: 'number' },
    active: { type: 'boolean' },
    config: { type: 'object' },
  },
};

describe('SchemaFieldRenderer', () => {
  it('renders a string field', () => {
    render(<SchemaFieldRenderer schema={schema} payload={{ name: 'my-bucket' }} />);
    expect(screen.getByText('name')).toBeInTheDocument();
    expect(screen.getByText('my-bucket')).toBeInTheDocument();
  });

  it('renders a number field', () => {
    render(<SchemaFieldRenderer schema={schema} payload={{ count: 42 }} />);
    expect(screen.getByText('42')).toBeInTheDocument();
  });

  it('renders a boolean field as a badge', () => {
    render(<SchemaFieldRenderer schema={schema} payload={{ active: true }} />);
    expect(screen.getByText('true')).toBeInTheDocument();
  });

  it('renders an object field as collapsed details', () => {
    render(<SchemaFieldRenderer schema={schema} payload={{ config: { key: 'val' } }} />);
    expect(screen.getByText('{...}')).toBeInTheDocument();
  });

  it('marks an unrecognized field (not in schema.properties) with badge', () => {
    render(<SchemaFieldRenderer schema={schema} payload={{ secret_key: 'xyz' }} />);
    expect(screen.getByText('secret_key')).toBeInTheDocument();
    expect(screen.getByText('unrecognized field')).toBeInTheDocument();
  });

  it('renders unrecognized field when schema has no properties', () => {
    render(<SchemaFieldRenderer schema={{}} payload={{ foo: 'bar' }} />);
    expect(screen.getByText('foo')).toBeInTheDocument();
    expect(screen.getByText('unrecognized field')).toBeInTheDocument();
  });
});
